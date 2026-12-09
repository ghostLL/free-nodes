#!/usr/bin/env python3
"""
免费 VPN 节点定时收集器 v2
- 来源: 公开免费订阅 (v2clash 当日, FreeHarbor verified, iboxz mix, morpheus best)
- 解析: vless / vmess / trojan / ss (明文或 base64)
- 去重: 按 server:port:uuid/password
- 连通性测试 (两级):
    1) TCP+TLS 握手 (初筛, 580/1163 通过) - 但这只能证明端口可达,
       2026-12-09 实测: 大量节点是 Cloudflare 前置的 VLESS-WS, TLS 握手
       对 Cloudflare 一定成功, 与 UUID/路径对不对无关, 所以 Egern 里
       大部分仍显示"服务器无法连接".
    2) Mihomo 真实出网测试 (v2 新增): 把候选节点装进 Mihomo, 用
       url-test 真正经每个节点拉 http://www.gstatic.com/generate_204,
       只有拿到 204 的才算能用. 这和 Egern 自己的健康检查是同一机制.
       需要 MIHOMO_BIN 环境变量指向 mihomo 二进制 (Actions 里由 workflow 下载);
       没有二进制时退回第 1 级, 并在 stats 里如实标注.
- 输出 (subs/):
    free-nodes.yaml  - Clash / Mihomo / Egern 可直接订阅的 YAML
    free-nodes.txt   - 明文 URI 列表
    free-nodes.base64.txt - base64 订阅 (v2rayN / Shadowrocket)
    stats.json       - 本次统计
- Egern 用法: 订阅链接 = https://raw.githubusercontent.com/ghostLL/free-nodes/main/subs/free-nodes.yaml
注意: 免费节点不保证稳定/安全, 不要用它传敏感数据. 默认只保留最快 100 个,
      避免 Egern 健康检查过久.
"""
import base64, json, re, socket, sys, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUBS = ROOT / "subs"
TODAY = datetime.now(timezone.utc).astimezone().strftime("%Y%m%d")

from datetime import timedelta
YESTERDAY = (datetime.now(timezone.utc).astimezone() - timedelta(days=1)).strftime("%Y%m%d")
SOURCES = [
    # v2clash 当日 (同 Airport3 的源, 每天更新; 当日未发布时用昨日兜底, 由主循环处理)
    f"https://v2clash.blog/Link/{TODAY}-v2ray.txt",
    f"https://v2clash.blog/Link/{YESTERDAY}-v2ray.txt",
    # FreeHarbor: 已真实出网验证过的
    "https://raw.githubusercontent.com/Leechuihui/FreeHarbor/main/sub/verified.txt",
    # iboxz mix (每 2 小时更新)
    "https://raw.githubusercontent.com/iboxz/free-v2ray-collector/main/main/mix.txt",
    # morpheus best: 来源评分 >=85 的 2000 个, 取前 500 行以控制测试量
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
]

MAX_PER_SOURCE = 500
MAX_KEEP = 100
EGRESS_CANDIDATES = 300  # TCP 初筛后取前 300 个做真实出网测试
TCP_TIMEOUT = 3.0
EGRESS_TIMEOUT_MS = 6000

def log(*a):
    print(f"[{datetime.now().strftime('%H:%M:%S')}]", *a, flush=True)

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "free-nodes-collector/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            if r.status != 200:
                log(f"  {url} -> HTTP {r.status}")
                return ""
            data = r.read()
            log(f"  {url} -> {len(data)} bytes")
            return data.decode(errors="ignore")
    except Exception as e:
        log(f"  {url} -> 失败: {e}")
        return ""

def try_b64_decode(text):
    text = text.strip()
    if not text:
        return ""
    # 整体 base64 (v2clash 格式)
    if "://" not in text:
        try:
            padded = text + "=" * (-len(text) % 4)
            return base64.b64decode(padded).decode(errors="ignore")
        except Exception:
            return text
    return text

def extract_uris(text):
    text = try_b64_decode(text)
    uris = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        # vmess 可能是裸 base64 json, 也可能在列表里
        if line.startswith(("vless://", "vmess://", "trojan://", "ss://", "ssr://", "hysteria2://", "tuic://")):
            uris.append(line)
        elif re.match(r"^[A-Za-z0-9+/=]{20,}$", line):
            try:
                d = base64.b64decode(line + "=" * (-len(line) % 4)).decode(errors="ignore")
                if "://" in d:
                    uris.extend([x.strip() for x in d.splitlines() if "://" in x])
            except Exception:
                pass
    return uris

def parse_uri(uri):
    """返回 dict: {proto, server, port, uuid/password, name, clash} 或 None (不支持的协议跳过)"""
    try:
        scheme = uri.split("://", 1)[0].lower()
        if scheme in ("hysteria2", "tuic", "ssr"):
            return None  # Clash 转换复杂且 Egern 常用协议已覆盖, 暂跳过; 明文列表里仍保留原 URI
        if scheme == "vmess":
            b64 = uri[8:].split("#", 1)[0]
            j = json.loads(base64.b64decode(b64 + "=" * (-len(b64) % 4)).decode(errors="ignore"))
            server, port = j.get("add"), int(j.get("port", 0))
            name = j.get("ps") or f"vmess-{server}:{port}"
            clash = {"name": name, "type": "vmess", "server": server, "port": port,
                     "uuid": j.get("id"), "alterId": int(j.get("aid", 0)),
                     "cipher": j.get("scy", "auto"), "tls": j.get("tls") == "tls",
                     "network": j.get("net", "tcp")}
            if j.get("tls") == "tls" and j.get("sni"):
                clash["servername"] = j["sni"]
            if j.get("net") == "ws":
                clash["ws-opts"] = {"path": j.get("path", "/"), "headers": {"Host": j.get("host", "")} if j.get("host") else {}}
            return {"proto": "vmess", "server": server, "port": port, "key": f"{server}:{port}:{j.get('id')}", "name": name, "clash": clash, "uri": uri}
        # 通用 URI: proto://userinfo@host:port?query#name
        parsed = urllib.parse.urlparse(uri)
        name = urllib.parse.unquote(parsed.fragment) if parsed.fragment else ""
        qs = urllib.parse.parse_qs(parsed.query)
        def q(k, d=""):
            return qs.get(k, [d])[0]
        host, port = parsed.hostname, parsed.port
        if not host or not port:
            return None
        if scheme == "vless":
            uuid = urllib.parse.unquote(parsed.username or "")
            name = name or f"vless-{host}:{port}"
            clash = {"name": name, "type": "vless", "server": host, "port": port, "uuid": uuid,
                     "tls": q("security") == "tls", "network": q("type", "tcp")}
            if q("sni"): clash["servername"] = q("sni")
            if q("flow"): clash["flow"] = q("flow")
            if q("type") == "ws":
                clash["ws-opts"] = {"path": q("path", "/"), "headers": {"Host": q("host")} if q("host") else {}}
            if q("type") == "grpc":
                clash["grpc-opts"] = {"grpc-service-name": q("serviceName", "")}
            return {"proto": "vless", "server": host, "port": port, "key": f"{host}:{port}:{uuid}", "name": name, "clash": clash, "uri": uri}
        if scheme == "trojan":
            pw = urllib.parse.unquote(parsed.username or "")
            name = name or f"trojan-{host}:{port}"
            clash = {"name": name, "type": "trojan", "server": host, "port": port, "password": pw, "tls": True}
            if q("sni"): clash["sni"] = q("sni")
            return {"proto": "trojan", "server": host, "port": port, "key": f"{host}:{port}:{pw}", "name": name, "clash": clash, "uri": uri}
        if scheme == "ss":
            # ss://method:password@host:port 或 ss://base64(method:password@host:port)
            raw = uri[5:]
            if "@" not in raw.split("#")[0].split("?")[0]:
                try:
                    raw = base64.b64decode(raw.split("#")[0].split("?")[0] + "==").decode(errors="ignore")
                    uri2 = "ss://" + raw + ("#" + parsed.fragment if parsed.fragment else "")
                    return parse_uri(uri2)
                except Exception:
                    return None
            userinfo = parsed.username or ""
            # username 可能是 base64(method:password)
            if ":" not in (urllib.parse.unquote(userinfo)):
                try:
                    userinfo = base64.b64decode(userinfo + "==").decode(errors="ignore")
                except Exception:
                    pass
            else:
                userinfo = urllib.parse.unquote(userinfo)
            if ":" not in userinfo:
                return None
            method, pw = userinfo.split(":", 1)
            name = name or f"ss-{host}:{port}"
            clash = {"name": name, "type": "ss", "server": host, "port": port, "cipher": method, "password": pw}
            return {"proto": "ss", "server": host, "port": port, "key": f"{host}:{port}:{pw}", "name": name, "clash": clash, "uri": uri}
        return None
    except Exception:
        return None

def env_intercepts_tcp():
    """自检: TEST-NET 地址 (192.0.2.1 / 198.51.100.1) 按 RFC 永远不应连通.
    若能"连通", 说明本机出口有透明代理拦截, TCP 测试结果全部是假阳性,
    必须放弃本地测试、改由 GitHub Actions (真实出口) 跑. 2026-12-09 实测:
    本 VM 的 198.19.0.1:3128 会接管任意 TCP, 连 192.0.2.1 都返回"成功",
    TLS 握手也报 WRONG_VERSION_NUMBER; 用户服务器直连 8.8.8.8:443 则超时."""
    for host in ("192.0.2.1", "198.51.100.1"):
        try:
            with socket.create_connection((host, 443), timeout=3):
                return True
        except Exception:
            pass
    return False

def tcp_test(node):
    host, port = node["server"], node["port"]
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=TCP_TIMEOUT):
            # TLS 节点再做一次握手, 确认对端真是 TLS 服务而不是拦截代理
            if node["clash"].get("tls"):
                import ssl
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                raw = socket.create_connection((host, port), timeout=TCP_TIMEOUT)
                try:
                    with ctx.wrap_socket(raw, server_hostname=node["clash"].get("servername") or host) as ss:
                        ss.do_handshake()
                finally:
                    raw.close()
            return (time.time() - t0) * 1000
    except Exception:
        return None

def sanitize_clash(proxy):
    """把解析出的 proxy 清理成 Mihomo 能校验通过的形状, 返回 None 表示丢弃."""
    p = dict(proxy)
    # vmess 的 cipher (scy) 缺失时会是 None, Mihomo 会报 unsupported security type;
    # 只留它支持的几种, 其余一律改 auto
    if p.get("type") == "vmess":
        if p.get("cipher") not in ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"):
            p["cipher"] = "auto"
        # vmess 只支持这些传输, xhttp/httpupgrade 是 VLESS 的, 直接丢弃
        if p.get("network") not in ("tcp", "ws", "http", "h2", "grpc"):
            return None
    if p.get("type") == "ss":
        if p.get("cipher") not in ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                                    "xchacha20-ietf-poly1305", "aes-128-cfb", "aes-256-cfb",
                                    "chacha20-ietf", "xchacha20",
                                    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                                    "2022-blake3-chacha20-poly1305"):
            return None
    net = p.get("network", "tcp")
    if net == "raw":
        p["network"] = "tcp"
        net = "tcp"
    if net not in ("tcp", "ws", "grpc", "http", "httpupgrade", "xhttp"):
        return None
    # xtls flow 只在 TLS + tcp 时合法, 否则 Mihomo -t 会报错
    if p.get("flow") and not (p.get("tls") and net == "tcp"):
        p.pop("flow", None)
    # ws 没有 path 时补默认
    if net == "ws" and "ws-opts" not in p:
        p["ws-opts"] = {"path": "/", "headers": {}}
    if net == "grpc" and "grpc-opts" not in p:
        p["grpc-opts"] = {"grpc-service-name": ""}
    # 空 headers 会让某些核心报错, 清掉
    if "ws-opts" in p and isinstance(p["ws-opts"].get("headers"), dict):
        p["ws-opts"]["headers"] = {k: v for k, v in p["ws-opts"]["headers"].items() if v}
    return p

def find_mihomo():
    import os, shutil
    for cand in (os.environ.get("MIHOMO_BIN", ""), "./mihomo", "/tmp/mihomo", shutil.which("mihomo") or ""):
        if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    return None

def mihomo_egress_test(candidates, mihomo_bin):
    """真实出网测试: 返回 {name: delay_ms}. 失败返回 None (由调用方退回 TCP 结果)."""
    import os, shutil, subprocess, tempfile
    import yaml as _yaml
    work = Path(tempfile.mkdtemp(prefix="mihomo-egress-"))
    proxies = []
    for n in candidates:
        p = sanitize_clash(n["clash"])
        if p is not None:
            proxies.append(p)
    if len(proxies) < 5:
        log("  出网测试: 可用 proxy 不足 5 个, 跳过")
        return None
    names = [p["name"] for p in proxies]
    cfg = {
        "mixed-port": 17890, "external-controller": "127.0.0.1:19090",
        "secret": "egress-test", "log-level": "warning",
        "proxies": proxies,
        "proxy-groups": [{"name": "TEST", "type": "url-test", "proxies": names,
                          "url": "http://www.gstatic.com/generate_204", "interval": 3600, "tolerance": 0}],
        "rules": ["MATCH,TEST"],
    }
    cfg_path = work / "config.yaml"
    cfg_path.write_text(_yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    # 校验, 报错的 proxy 逐个剔除再试 (最多 30 个)
    # Mihomo 报错格式是 "proxy <序号>: <类型>: <原因>", 序号是 proxies 列表里的下标,
    # 不是名字 - 之前按名字剔除永远剔不掉, 同一个 proxy 会反复报错.
    for _ in range(30):
        r = subprocess.run([mihomo_bin, "-t", "-d", str(work), "-f", str(cfg_path)],
                           capture_output=True, text=True, timeout=60)
        if "test is successful" in (r.stdout + r.stderr):
            break
        err = r.stdout + r.stderr
        log(f"  出网测试: 配置校验失败: {err.strip()[:1000]}")
        m = re.search(r"proxy (\d+):", err)
        if m:
            idx = int(m.group(1))
            # 下标可能是 0 起也可能是 1 起, 先按 0 起, 错了下一轮报错会再指过来
            if 0 <= idx < len(proxies):
                log(f"  出网测试: 剔除第 {idx} 个 proxy {proxies[idx]['name']}")
                proxies.pop(idx)
            elif 1 <= idx <= len(proxies):
                log(f"  出网测试: 剔除第 {idx} 个 proxy {proxies[idx-1]['name']}")
                proxies.pop(idx - 1)
            else:
                return None
        else:
            m2 = re.search(r"'([^']+)'", err)
            if not m2:
                return None
            proxies = [p for p in proxies if p["name"] != m2.group(1)]
        if len(proxies) < 5:
            return None
        cfg["proxies"] = proxies
        cfg["proxy-groups"][0]["proxies"] = [p["name"] for p in proxies]
        cfg_path.write_text(_yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    else:
        return None
    proc = subprocess.Popen([mihomo_bin, "-d", str(work), "-f", str(cfg_path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        import urllib.request
        # 等控制器起来
        for _ in range(20):
            time.sleep(1)
            try:
                req = urllib.request.Request("http://127.0.0.1:19090/version",
                                             headers={"Authorization": "Bearer egress-test"})
                if urllib.request.urlopen(req, timeout=3).status == 200:
                    break
            except Exception:
                pass
        else:
            log("  出网测试: Mihomo 控制器未起来")
            return None
        # 逐个测速: GET /proxies/{name}/delay (整组 delay 会在个别节点超时时
        # 直接返回 504, 拿不到其他节点的结果, 所以不用它)
        import urllib.parse as _up
        def one(name):
            try:
                url = ("http://127.0.0.1:19090/proxies/" + _up.quote(name, safe="") +
                       f"/delay?timeout={EGRESS_TIMEOUT_MS}&url=http://www.gstatic.com/generate_204")
                req = urllib.request.Request(url, headers={"Authorization": "Bearer egress-test"})
                data = json.loads(urllib.request.urlopen(req, timeout=EGRESS_TIMEOUT_MS / 1000 + 10).read())
                d = int(data.get("delay", 0))
                return (name, d) if d > 0 else None
            except Exception:
                return None
        result = {}
        with ThreadPoolExecutor(max_workers=20) as ex:
            for r in ex.map(one, [p["name"] for p in proxies]):
                if r:
                    result[r[0]] = r[1]
        log(f"  出网测试: {len(result)}/{len(proxies)} 个真正出网成功")
        return result
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        shutil.rmtree(work, ignore_errors=True)

def main():
    SUBS.mkdir(parents=True, exist_ok=True)
    all_uris, per_source = [], {}
    for url in SOURCES:
        log("拉取", url)
        text = fetch(url)
        uris = extract_uris(text)[:MAX_PER_SOURCE]
        per_source[url] = len(uris)
        all_uris.extend(uris)
        log(f"  -> {len(uris)} 条 URI")
    log(f"共拉取 {len(all_uris)} 条")

    nodes, seen = [], set()
    skipped_proto = 0
    for uri in all_uris:
        n = parse_uri(uri)
        if n is None:
            skipped_proto += 1
            continue
        if n["key"] in seen:
            continue
        seen.add(n["key"])
        # 名字去重: Egern/Clash 要求 name 唯一
        nodes.append(n)
    log(f"去重后 {len(nodes)} 个 (跳过不支持协议 {skipped_proto} 条)")

    # 名字唯一化
    name_count = {}
    for n in nodes:
        base = re.sub(r"[^\w\-.\u4e00-\u9fa5]+", "-", n["name"]).strip("-") or n["proto"]
        name_count[base] = name_count.get(base, 0) + 1
        n["name"] = base if name_count[base] == 1 else f"{base}-{name_count[base]}"
        n["clash"]["name"] = n["name"]

    intercepted = env_intercepts_tcp()
    tcp_reachable = None
    egress_reachable = None
    if intercepted:
        log("!! 自检发现出口透明代理拦截: 本次不做连通性测试, 只做去重汇总.")
        log("   连通性测试必须在 GitHub Actions 里跑 (见 .github/workflows/collect.yml).")
        ok = nodes[:]  # 保留上游已测试过的顺序, 不伪造延迟
        for n in ok:
            n["latency_ms"] = None
        kept = ok[:MAX_KEEP]
        test_method = "skipped-intercept-detected"
    else:
        log(f"开始 TCP+TLS 初筛 ({len(nodes)} 个, 超时 {TCP_TIMEOUT}s, 并发 50)...")
        with ThreadPoolExecutor(max_workers=50) as ex:
            latencies = list(ex.map(tcp_test, nodes))
        ok = []
        for n, lat in zip(nodes, latencies):
            if lat is not None:
                n["latency_ms"] = round(lat)
                ok.append(n)
        ok.sort(key=lambda x: x["latency_ms"])
        tcp_reachable = len(ok)
        log(f"TCP 初筛连通 {len(ok)}/{len(nodes)}")
        # 第 2 级: 真实出网测试 (只有它能发现 UUID/路径错了的节点)
        mihomo_bin = find_mihomo()
        egress = None
        if mihomo_bin:
            log(f"开始 Mihomo 真实出网测试 (前 {min(EGRESS_CANDIDATES, len(ok))} 个, {mihomo_bin})...")
            egress = mihomo_egress_test(ok[:EGRESS_CANDIDATES], mihomo_bin)
        else:
            log("未找到 Mihomo 二进制 (MIHOMO_BIN), 跳过真实出网测试")
        if egress and len(egress) >= 5:
            egress_reachable = len(egress)
            kept = [n for n in ok if n["name"] in egress]
            for n in kept:
                n["latency_ms"] = egress[n["name"]]
            kept.sort(key=lambda x: x["latency_ms"])
            kept = kept[:MAX_KEEP]
            test_method = "mihomo-egress"
            ok = kept
            log(f"真实出网成功 {egress_reachable} 个, 保留最快 {len(kept)} 个")
        else:
            kept = ok[:MAX_KEEP]
            test_method = "tcp+tls-handshake"
            log(f"出网测试不可用/通过过少, 退回 TCP 结果, 保留 {len(kept)} 个 (Egern 里可能仍有连不上的)")
    if intercepted:
        log(f"未测试, 保留上游顺序前 {len(kept)} 个")
    for n in kept[:10]:
        lat = f"{n['latency_ms']:6.0f}ms" if n["latency_ms"] is not None else "  未测"
        log(f"  {lat} {n['proto']:6s} {n['name'][:60]}")

    # 输出 1: Clash YAML (Egern 订阅)
    names = [n["name"] for n in kept]
    import yaml
    doc = {
        "proxies": [n["clash"] for n in kept],
        "proxy-groups": [
            {"name": "🚀 免费节点自动选择", "type": "url-test", "proxies": names,
             "url": "http://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50},
            {"name": "👆 免费节点手动选择", "type": "select", "proxies": names},
        ],
    }
    (SUBS / "free-nodes.yaml").write_text(
        "# 免费节点汇总 (自动收集+连通性测试, 每天更新)\n"
        f"# 更新时间: {datetime.now().astimezone().isoformat(timespec='seconds')}\n"
        f"# 测试方式: {test_method}; 连通 {(egress_reachable if egress_reachable is not None else len(ok)) if not intercepted else '未测'}/{len(nodes)}, 保留 {len(kept)} 个\n"
        + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")

    # 输出 2/3: 明文 + base64 订阅
    txt = "\n".join(n["uri"] for n in kept) + "\n"
    (SUBS / "free-nodes.txt").write_text(txt, encoding="utf-8")
    (SUBS / "free-nodes.base64.txt").write_text(base64.b64encode(txt.encode()).decode(), encoding="utf-8")

    stats = {
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "date": TODAY,
        "test_method": test_method,
        "sources": per_source,
        "fetched_total": len(all_uris),
        "deduped": len(nodes),
        "reachable": egress_reachable if egress_reachable is not None else (len(ok) if not intercepted else None),
        "tcp_reachable": tcp_reachable,
        "egress_reachable": egress_reachable,
        "kept": len(kept),
        "skipped_unsupported_proto": skipped_proto,
        "fastest_ms": kept[0]["latency_ms"] if kept and kept[0]["latency_ms"] is not None else None,
        "by_proto": {p: sum(1 for n in kept if n["proto"] == p) for p in sorted(set(n["proto"] for n in kept))},
    }
    (SUBS / "stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    log("写出:", ", ".join(p.name for p in SUBS.iterdir()))
    log(json.dumps(stats, ensure_ascii=False))

if __name__ == "__main__":
    main()
