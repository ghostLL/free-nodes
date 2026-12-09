# 免费节点汇总

每天自动从公开免费源收集 VLESS / VMess / Trojan / SS 节点, 去重后在 GitHub Actions
(真实出口, 无透明代理) 做 TCP + TLS 握手连通性测试, 只保留能连通的最快 100 个,
生成 Egern / Clash / Mihomo 可直接订阅的文件.

## Egern 订阅链接

仓库: ghostLL/free-nodes

```
https://raw.githubusercontent.com/ghostLL/free-nodes/main/subs/free-nodes.yaml
```

镜像 (GitHub 直连慢时用):

```
https://fastly.jsdelivr.net/gh/ghostLL/free-nodes@main/subs/free-nodes.yaml
```

在 Egern 里添加订阅, 选上面这个链接即可. 订阅里自带两个策略组:
`🚀 免费节点自动选择` (url-test, 每 300 秒测速) 和 `👆 免费节点手动选择`.

其他客户端可用:
- 明文 URI 列表: `subs/free-nodes.txt`
- base64 订阅 (v2rayN / Shadowrocket): `subs/free-nodes.base64.txt`

## 来源

| 来源 | 说明 |
|---|---|
| v2clash 当日/昨日 | 同 Airport3 的源; 2026-12-08/09 两天返回 404, 疑似未发布或改名, 其余 3 个源仍可覆盖 |
| FreeHarbor verified | 已真实出网验证过的节点 |
| iboxz free-v2ray-collector mix | 每 2 小时更新 |
| morpheus v2ray-config best | 来源评分 >=85 的节点, 取前 500 |

## 定时

`.github/workflows/collect.yml`: 每天 10:00 CST (02:00 UTC) 自动跑, 有变化才提交.
也可手动在 Actions 页点 Run workflow 立即跑一次.

## 重要说明

- 免费节点不保证稳定、安全, 只代表测试那一刻能连通. 不要用它传敏感数据.
- 本地 (Muse VM) 跑 `tools/collect.py` 时, 出口透明代理会让任意 TCP 都"成功",
  脚本自检到后会跳过测试并在 `subs/stats.json` 里写 `test_method: skipped-intercept-detected`,
  绝不伪造"1163/1163 连通"的结果. 用户服务器直连 8.8.8.8:443 也超时,
  所以真实测试只能在 GitHub Actions 里做.
- 保留上限 100 个节点: 节点过多会让 Egern 健康检查耗时过长.
- 不支持的协议 (hysteria2 / tuic / ssr) 在 Clash YAML 里跳过, 但上游原始列表不受影响.
