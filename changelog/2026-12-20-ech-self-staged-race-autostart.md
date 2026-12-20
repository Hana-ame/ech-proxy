# Changelog — 2026-12-20: 目标自带 ECH、分阶段竞速与 Windows 开机自启动

> **变更日期**：2026-12-20
>
> **版本**：v3.11.0（minor）

## 一、目标自带 ECH 直连通道（ech-self）

- `echproxy/ech/client.go` 新增 `ECHSelfDo`：读取目标域名自己的 HTTPS RR (type=65) `ech=` 配置，拨目标真实 IP，外层 SNI 用配置的 `public_name`、内层用真实域名，指纹使用 `utls.HelloGolang`（Chrome/Firefox 指纹带 ECH 会被网络 RST）。
- `fetchTargetECHConfig` 增加 singleflight 并发去重、5 分钟负缓存（上限 512）与配置缓存（上限 256）；遇到确定性 TLS 拒绝（ECH rejection / alert）时清除缓存并重取；握手失败仅网络层不可达才 `MarkBadIP`。

## 二、多通道探测改为分阶段竞速

- `AllTransportModes` 扩为 `direct / fragment / ech-self / ech-cf / sni-none / sni-front`。
- `probeAllModes` 分三阶段、阶段内并行竞速、阶段间按 `probeStageStagger`（500ms）阶梯启动：
  1. `sni-front` + `sni-none`（最先发，不带 `0xfe0d`）
  2. `direct` + `fragment`
  3. `ech-cf` + `ech-self`（带 ECH，单独放最后，避免其 `0xfe0d` 触发的 RST 连坐其他通道）
- 当前阶段全挂立即推进下一阶段；任一通道成功即返回并取消其余分支；仅全部通道均实际执行且失败时返回 `*AllModesFailedError`。

## 三、SNI 指纹与 RST 连坐修复

- 新增 `stripECHGrease`：非 ECH 的 uTLS 握手前移除预设指纹中的 GREASE-ECH（`0xfe0d`）扩展；真实 ECH 路径保留。
- SNI 通道（`sni` / `sni-none`）新增 `dialUTLSWithGolangWrapper`，优先用 `utls.HelloGolang`（不含 `0xfe0d`），失败再回退 Chrome/Firefox 伪装链。

## 四、误拉黑与分片修复

- `client.go` / `h3.go`：仅在 `isIPUnreachableError` 为真（TCP 不可达/超时）时才 `netdial.MarkBadIP`，TLS 协议层拒绝不再拉黑健康 CF IP。
- `fragment.go`：`fragmentSplitDelay = 8ms`，在分片/记录之间插入发包间隔，防止内核 TSO/GSO 合包；`splitClientHelloAtSNI` 兼容首条 ClientHello 后带尾随记录；新增 `fragment_test.go`。

## 五、Windows 开机自启动

- 新增 `-autostart` / `-no-autostart` / `-autostart-status` 命令行开关与托盘菜单「开机自启动 (Start with Windows)」（读写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 的 `ech-proxy`，值为带引号 exe 路径 + `-no-browser`）。
- 新增 `win/autostart.go`、`win/autostart_windows.go`、`win/autostart_other.go` 及测试。

## 六、回退门禁（承接 v3.10.0 之后、v3.11.0 之前的未发版修复）

- 包含 `6174ea3`（必须穷尽全部本地通道后才回退上游）、`3395a1f`（DNS 解析失败不误判为通道已穷尽，防止提前回退）。

## 七、测试

- 更新 `ech_test.go` 分阶段顺序断言 `TestRoundTripProbeStagesOrder`；新增 `fragment_test.go`、`autostart_test.go` 及目标 ECH 相关单测。
- `go vet`、全量测试（跳过网络测试 `TestNyaaFragmentDo`）通过，`win` 包交叉编译通过。
