# Changelog — 2026-12-01: v3.10.0 全代理模式劫持加固

> **变更日期**：2026-12-01
>
> **关联需求**：修复 PAC 二级全局代理 Failover 导致浏览器 5 分钟 Bad Proxy 静默偷跑流量；拆分 DIRECT bypass 与代理 bypass；重构 fragment/sni/ech 探测顺序并隔离 IP 冷却；清理 Windows 系统代理残留。

## 一、切断 PAC 二级全局代理 Failover

- `PROXY_STR` 从 `PROXY <ech-proxy>; <fallback>` 改为 `PROXY <ech-proxy>; DIRECT`，不再把全局代理暴露给浏览器 PAC Failover。
- 根因：Chromium / Edge / WinHTTP 在 ech-proxy 瞬时连接失败、拒绝或并发超限时会把本地代理标记为 Bad Proxy（默认约 5 分钟）；期间所有请求（包括本可走 fragment/sni/ech 的站点）直接逃逸到全局代理，且 ech-proxy 日志无痕迹。
- 服务端 `proxy.go` 仍保留逐请求、完整探测失败后的 fallback 能力；PAC 层只负责把流量送进 ech-proxy，Fallback 由服务端统一掌控。

## 二、拆分 DIRECT bypass 与代理 bypass

- 新增 `directBypassList` / `DIRECT_BYPASS_*`：国内网银、支付宝/微信支付、Windows Update、Apple 系统更新、OCSP/CRL 等只需跳过本地 CA MITM 的域名统一走 `DIRECT`，不再消耗 `-fallback` 全局代理流量。
- `bypass.txt` / 内置境外敏感域名仍走 `FALLBACK_STR`，优先于 `-all` 与 pac.txt 白名单。
- 新增 `GeneratePACWithAllRules` 支持双层规则；旧 `GeneratePACWithRules` 签名保留兼容。

## 三、提高本地并发上限

- `DefaultPerPeerMaxTunnels` 128 → 512，`DefaultGlobalMaxTunnels` 1024 → 2048。
- `tlsChan` / `plainChan` 缓冲 128 → 512，降低多标签页 / 瀑布流场景触发连接排队或瞬时失败的概率。

## 四、重构 RoundTrip 探测链与 IP 冷却

- 入口先调用 `DetectTransportModeWithStatus`，按目标特征选择首试通道，避免无脑串行 FragmentDo → SNI → ECH。
- 删除 `raceModes` 中对 sni 的重复尝试。
- `MarkBadIP` 仅在 TCP 建连超时 / 拒绝时调用；TLS 握手拒绝或证书不匹配不再拉黑 IP、不再清空 `ipCache`，避免跨通道连坐。
- Singleflight 完成后若仍未命中路由缓存，继续完整探测流程，不再退化为只跑 FragmentDo。
- `directDo` 成功后写入 `setCachedRoute(host, "direct")`。
- 服务端 fallback 仅在完整尝试所有适用通道后触发，日志改为 `Direct/Frag/SNI/ECH all failed`；新增 `fallback_hits` 计数并在 `/statusz` 暴露。

## 五、清理 Windows 系统代理残留

- 切换到 PAC 或直连模式且 `proxyServer == ""` 时，同步删除注册表 `ProxyServer` 残留，防止不解析 PAC 的软件继续读取旧全局代理地址偷跑流量；退出时仍由 `originalState` 无损恢复。

## 六、测试与验证

- 新增 PAC 无二级 Failover / DIRECT bypass、bypass 域名归一化、ECH 探测与服务端 fallback 相关回归测试。
- CI 全绿：Go CI & Smoke Test（`-race` 全量测试、跨平台交叉编译、CLI 验证）、ech-proxy build、Flutter FFI contract、Generic libech C-Shared Library。
