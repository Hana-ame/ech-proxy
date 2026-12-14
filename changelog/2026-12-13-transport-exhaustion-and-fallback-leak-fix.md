# Changelog — 2026-12-13: 修复多通道假穷尽导致提前回退全局代理漏出

> **变更日期**：2026-12-13
>
> **关联需求**：修复 `ech-proxy` 在未完整跑完本地通道尝试（TLS Record 分片、无 SNI 补试、或 DoH/DNS 解析失败未实际拨号）的情况下，提前触发 `AllModesFailedError` 回退上游全局代理（`-fallback`），导致请求漏出的问题。

## 一、阻断 DNS/DoH 解析失败误判为「4 通道已穷尽」

- 在 `echproxy/ech/sni.go` 新增哨兵错误 `ErrDNSResolveFailed`，并在 `doResolveHostIPs` 返回无可用记录错误时通过 `%w` 包装该错误。
- 更新 `AllModesFailedError.ExhaustedAllModes()`：遍历 `AllTransportModes`（`direct / fragment / sni / ech`）时，若任一通道的错误链命中 `errors.Is(err, ErrDNSResolveFailed)`，直接返回 `false`。
- 根因：当 DoH 瞬时故障、命中负缓存或当前 `ipMode`（默认仅 `v4`）无记录时，`direct / fragment / sni` 在解析阶段即立刻报错，从未真正发起 TCP/TLS 拨号；此时若 `ech` 同时失败，旧实现仍会凑齐 4 个模式错误并返回 `IsAllModesFailed(err) == true`，触发 `proxy.go` / `proxyserver.go` 直接回退到全局代理。

## 二、修复 `FragmentDo` 未执行 TLS Record 分片的回归问题

- 在 `echproxy/ech/fragment.go` 中将 `FragmentDo` 传给 `roundTripUTLS` 的首包包装器由 `newTCPFragmentConn(c, 32)` 改为 `newTLSFragmentConn(c, 32)`。
- 恢复 `dialUTLSWithWrapper`（`echproxy/ech/sni.go`）原本的三级降级链路：
  1. **TLS ClientHello 双记录分片（`splitClientHelloAtSNI`）+ `HelloChrome_120`**；
  2. 握手被源站拒绝时降级为 **纯 TCP 分段 + `HelloChrome_120`**；
  3. 仍失败时再降级为 **纯 TCP 分段 + `HelloFirefox_120`**。
- 根因：此前 `FragmentDo` 误传 `newTCPFragmentConn`，导致前两次尝试完全重复、已实现的 `newTLSFragmentConn` 从未被调用。

## 三、`SNIFrontDo` 在固定伪装 SNI 被拒时补试无 SNI 握手

- 在 `echproxy/ech/sni.go` 的 `SNIFrontDo` 中：当未显式指定 `customSNI`，且默认哈希选出的伪装 SNI 失败（排除证书错误、DNS 解析失败与客户端取消），且请求体可安全重放（无 body 或具备 `GetBody`）时，自动调用 `rewindRequestBody(req)` 并补试一次 `sni="none"`（无 SNI 扩展握手），仍失败后再判定 `sni` 通道失败。

## 四、回归测试与验证

- 在 `echproxy/ech/ech_test.go` 新增 `TestRoundTripDNSResolveFailureDoesNotReportAllModesFailed`，锁定「DNS/DoH 解析失败不得报告 `IsAllModesFailed=true`」的契约。
- 保留 `echH3Enabled` 默认关闭以兼容现有 `TestECHHTTP3DefaultOffAndToggle` 及托盘热开关测试（需要 ECH HTTP/3 备选时可通过托盘或 `SetECHHTTP3(true)` 开启）。
- 注：请在具备 Go 工具链的本地环境运行 `go test ./...` 完成最终编译与测试验证。
