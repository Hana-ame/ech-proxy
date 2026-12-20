## v3.11.1

> **本次为 patch 版本**：仅将 Windows 托盘右键菜单中的“反馈 (https://chatto.4545810.xyz)”更名为“聊天与反馈 (https://chatto.4545810.xyz)”，功能与链接不变。变更详情见 [changelog/2026-12-20-tray-feedback-label.md](changelog/2026-12-20-tray-feedback-label.md)。

### Fixes

- **托盘菜单文案**：`win/tray.go` 中 `TrayCmdOpenFeedback` 菜单标题由 `反馈 (<url>)` 改为 `聊天与反馈 (<url>)`，同步更新 README 菜单说明与 `win/main_test.go` 断言；点击仍打开 `https://chatto.4545810.xyz`。

## v3.11.0

> **本次为 minor 版本**：新增目标域名自带 ECH 的直连通道（`ech-self`）与 Windows 开机自启动选项；多通道探测改为分阶段竞速（SNI 最先、ECH 最后），并修复误拉黑健康 IP、分片合包与 SNI 指纹被 RST 的问题。变更详情见 [changelog/2026-12-20-ech-self-staged-race-autostart.md](changelog/2026-12-20-ech-self-staged-race-autostart.md)。

### Features

- **目标自带 ECH（`ech-self`）**：读取目标域名 HTTPS RR (type=65) 的 `ech=` 配置直连目标 IP，外层 SNI 用 `public_name`、内层用真实域名，指纹用 `utls.HelloGolang`；带 singleflight、5 分钟负缓存与配置缓存，确定性 TLS 拒绝时自动清缓存重取。
- **多通道分阶段竞速**：`direct / fragment / ech-self / ech-cf / sni-none / sni-front` 六个独立通道；`sni-front + sni-none` 最先并行竞速，`direct + fragment` 其次，带 ECH 的 `ech-cf + ech-self` 单独放最后，避免 `0xfe0d` 触发的 RST 连坐导致全挂；阶段间 500ms 阶梯，当前阶段全挂立即推进，任一成功即返回并取消其余分支。
- **Windows 开机自启动**：新增 `-autostart`、`-no-autostart`、`-autostart-status` 与托盘勾选菜单；写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 的 `ech-proxy` 值（带引号 exe 路径 + `-no-browser`）。

### Fixes

- **不再误拉黑健康 IP**：`client.go` / `h3.go` 仅在 TCP 不可达/超时时 `MarkBadIP`，TLS 协议层拒绝不拉黑同 IP 上其他站点。
- **SNI 指纹被 RST**：非 ECH 的 uTLS 握手移除预设 GREASE-ECH（`0xfe0d`）；SNI 通道优先使用 `HelloGolang` 指纹，失败再回退 Chrome/Firefox 伪装链。
- **分片被内核合包**：TLS Record / 纯 TCP 分片之间增加 8ms 发包间隔；`splitClientHelloAtSNI` 兼容首条 ClientHello 后的尾随记录。
- **回退门禁**：必须穷尽全部本地通道且非 DNS 解析失败才允许回退全局代理，避免提前漏入 `-fallback`。

## v3.10.0

> **本次为 minor 版本**：全代理模式劫持加固。切断 PAC 二级全局代理 Failover，拆分 DIRECT bypass 与代理 bypass，重构 fragment/sni/ech 探测链并隔离 IP 冷却，清理 Windows 系统代理残留。变更详情见 [changelog/2026-12-01-all-mode-hijack-hardening.md](changelog/2026-12-01-all-mode-hijack-hardening.md)。

### Fixes

- **切断 PAC 二级全局代理 Failover**：`PROXY_STR` 从 `PROXY <ech-proxy>; <fallback>` 改为 `PROXY <ech-proxy>; DIRECT`，避免 Chromium / Edge / WinHTTP 在 ech-proxy 瞬时失败时把本地代理标记 Bad Proxy 约 5 分钟、期间全站静默逃逸到全局代理。
- **拆分 DIRECT bypass 与代理 bypass**：国内网银、支付、Windows Update、Apple 系统更新、OCSP/CRL 等域名统一走 `DIRECT`，不再消耗 `-fallback` 流量；`bypass.txt` 境外敏感域名仍走 `FALLBACK_STR`。
- **清理 Windows 系统代理残留**：切换到 PAC / 直连且 `proxyServer == ""` 时删除注册表 `ProxyServer`，防止不解析 PAC 的程序偷跑旧全局代理。
- **重构 RoundTrip 探测链**：先按 `DetectTransportModeWithStatus` 选择首试通道；`MarkBadIP` 仅在 TCP 建连超时/拒绝时调用，TLS 握手失败不再跨通道连坐；Singleflight 未命中缓存时继续完整探测；`directDo` 成功写入路由缓存；删除 `sni` 重复尝试。

### Improvements

- **本地并发上限提升**：`DefaultPerPeerMaxTunnels` 128 → 512，`DefaultGlobalMaxTunnels` 1024 → 2048，`tlsChan` / `plainChan` 缓冲 128 → 512。
- **Fallback 可观测性**：服务端完整探测失败后才允许 fallback，日志改为 `Direct/Frag/SNI/ECH all failed`，`/statusz` 新增 `fallback_hits` 计数。

### Tests

- 新增 PAC 无二级 Failover / DIRECT bypass、bypass 域名归一化、ECH 探测与服务端 fallback 相关回归测试。
- CI 全绿：Go CI & Smoke Test（`-race` 全量测试、跨平台交叉编译、CLI 验证）、ech-proxy build、Flutter FFI contract、Generic libech C-Shared Library。

## v3.9.1

> **本次为 patch 版本**：修复 v3.9.0 的 `-proxy-server` 出口在回退重试时丢 POST body 的真 bug，并对照 api-pack 参考实现补齐 CORS / URL 生成器页 / bypass 优先 / 伪造头剥离（均属该新出口自身的完善，不动其它出口与默认行为），故 3.9.0 → 3.9.1。变更详情见 [changelog/2026-11-30-proxy-server-exit.md](changelog/2026-11-30-proxy-server-exit.md)。

### Fixes

- **修复回退重试丢 POST body（v3.9.0 真 bug）**：v3.9.0 的 `-proxy-server` 出口在直连失败回退到 `-fallback` 时**复用同一个 `upReq`**，而其 body 在第一次 `roundTrip` 后已被消费完，导致 POST/PUT 回退重试**发出空 body**。现缓冲 ≤ `maxBufferedReqBody` 的请求体，回退时 `upReq.Clone` + `attachReplayBody` 原样重放。新增 `TestProxyServerHandlerPostBodyReplayedOnFallback` 锁死（直连失败 → fallback 收到的 body 必须等于原始 `hello-body`）。

### Features（对齐 api-pack 使用形态）

- **CORS 跨源读取**：让任意网页能把本出口当图片/资源反代用。回显 `Origin` + `OPTIONS` 预检 `204`。**安全取舍**：绝不回写 `Access-Control-Allow-Credentials`（回写会构成「任意网页带凭据读 loopback 反代响应」这一已知漏洞，与 `/statusz` CORS 收敛同一教训）。新增 `TestProxyServerHandlerCORSPreflight` 断言 `Allow-Credentials` 必须为空。
- **无目标时友好降级**：`/` 返回内嵌「Proxy URL Generator」生成器页（`assets/proxy-server.html`，`go:embed`）；`/favicon.ico` 与其余路径重定向门户。新增 `TestProxyServerHandlerMissingHostShowsGenerator`。
- **bypass.txt 命中优先直交 `-fallback`**：`ProxyServerOptions` 新增 `AdScript`（`win/main.go` 传入 `srv.AdScript`），命中 bypass 的域名优先走上游兜底代理，未配置 `-fallback` 时退回正常 fragment/sni/ech。
- **未指定 `Origin`/`Referer` 时显式删除**：不再把客户端的跨源 `Origin` 原样透传给上游。
- **更完整的伪造头剥离**：补齐 `Forwarded` / `CF-Connecting-IP` / `True-Client-IP` / `X-Client-IP` / `Via` / `X-Forwarded-Port`。

### Tests

- `-proxy-server` 出口单测扩到 9 个（全离线，stub `roundTripFn`）：转发与 URL/Host 拼装、无目标生成器页、OPTIONS 预检 + 无凭据断言、POST body 回退重放、IP 目标 403、`X-Host` + 头覆盖、`params` base64 JSON、3xx `Location` 重写、`ServeProxyServer` 空 addr 不监听 / 443 拒绝。

### Verification

- 本地：`go build ./...`、`go vet ./...` 通过；改动文件 `gofmt` clean；`go test ./echproxy/ -run 'TestProxyServer|TestServeProxyServer'` 9/9 PASS；`go test ./echproxy/ ./win/` 全绿。
- 真实二进制冒烟：生成器页 `200` + `Proxy URL Generator` marker 命中；`OPTIONS` `204`；`Access-Control-Allow-Origin` 回显且**无** `Access-Control-Allow-Credentials`；根路径 `X-Host: www.baidu.com` 转发 `200`；`/img` 的上游 `301` 其 `Location` 正确重写为仍经本出口（带回 `proxy_host`/`proxy_scheme`）。
- 注：`TestNyaaFragmentDo` 在墙内本地网络下因 `nyaa.si` 整 IP TLS 全 RST 而失败，与本版无关；CI 上通过。

## v3.9.0

> **本次为 minor 版本**：新增 `-proxy-server` 额外出口（新功能：一个 api-pack `proxy_host` 兼容的独立监听端口，客户端无需装 CA / 不改系统代理），不改既有 PAC / 443 / 8443 三方案的默认行为与配置语义，故 3.8.2 → 3.9.0。变更详情见 [changelog/2026-11-30-proxy-server-exit.md](changelog/2026-11-30-proxy-server-exit.md)。

### Features

- **新增 `-proxy-server <地址>` 额外出口（默认关闭）**（用户需求：再加一个出口，必须在 console 用 flag 开启，效果与 api-pack 的 `proxy_host` 一致）：
  - **行为**：`-proxy-server` 设置了监听地址即开启、不传则该出口完全不存在（listen addr 就是 flag 值，如 `-proxy-server 127.0.0.1:8080`）。这是继 PAC 方案（本地 CA MITM + CONNECT）与 443 / 8443 反代之外的第三个出口：一个独立的明文 HTTP 监听端口，实现与 api-pack `proxy_host` 完全兼容的反代契约，**客户端既不用装 CA、也不用改系统代理**，把请求打到该端口即可。
  - **目标指定三等价方式**（与 api-pack 一致）：`?proxy_host=`（query）> `X-Host`（头）> `params`（base64 的 JSON `{host,scheme,referer,origin,query}`，其中 `query` 原样拼回上游请求）；可选覆盖 `proxy_referer`/`X-Referer`、`proxy_cookie`/`X-Cookie`、`proxy_origin`/`X-Origin`、`proxy_scheme`/`X-Scheme`。
  - **上游统一经 fragment/sni/ech 转发**：复用与 PAC / 443 / 8443 三方案同一条 `cloudflare_ech.RoundTrip`（经 `echproxy/proxy.go` 的 `roundTripFn`），不另写传输层——ECH 域前置、SNI 伪装、TCP 报文级分片、DoH 引导、uTLS 指纹全部一致生效。
  - **兜底逃逸一致**：在 `SetFallbackProxy` 之后启动，直连分片被封时同样无感回落到 `-fallback` 配置的上游代理（与 PAC 主线同一开关、同一规则）。
  - **两出口可同时运行**：独立监听地址与主端口（默认 8443）互不干扰。
  - **头处理与 3xx**：`rewrite.CopyRawHeaders` 透传 + 剥 hop-by-hop + 剥客户端可伪造的 `X-Forwarded-*` / `X-Real-Ip`；上游重定向的 `Location` 重写为仍经本出口访问（重建 `proxy_host` / `proxy_scheme` 等），行为对齐 api-pack。
  - **SSRF 边界**：HTTP 路径只接受域名目标，IP / 裸主机名一律 `403`；CONNECT 复用 `checkConnectTarget` 的私有 / 保留地址判定；`-proxy-server` 禁止监听 443（443 是 `.*.443.exe` 专用端口）；443 方案下该出口一律不启动。
  - **实现**：新增 `echproxy/proxyserver.go`（`ProxyServerOptions` / `newProxyServerHandler` / `rewriteProxyLocation` / `ServeProxyServer` / `handleProxyServerConnect`）；`win/main.go` 新增 `ProxyServerAddr` 字段与 `-proxy-server` flag（env `ECH_PROXY_PROXY_SERVER`）+ 443 校验 + 启动 / 退出收口 + 帮助文本。

### Tests

- 新增 `echproxy/proxyserver_test.go`，7 个离线用例（stub `roundTripFn`，不打真实网络）：`proxy_host` 转发与上游 URL / Host 拼装、缺目标 400、IP 目标 403、`X-Host` + `X-Referer`/`X-Cookie`/`X-Scheme` 覆盖、`params` base64 JSON（含 `query` 原样拼回）、3xx `Location` 重写、`ServeProxyServer` 空 addr 不监听 / 443 拒绝。

### Verification

- 本地：`go build ./...`、`go vet ./...` 通过；改动文件 `gofmt` clean；`go test ./echproxy/ -run 'TestProxyServer|TestServeProxyServer'` 7/7 PASS。
- 真实二进制冒烟（`-proxy-server 127.0.0.1:18080`）：启动日志打出 `[proxy-server] api-pack proxy_host compatible exit listening on 127.0.0.1:18080 (all upstream via fragment/sni/ech)`；经出口真实请求 `X-Host: www.baidu.com` → `http_code=200`，`?proxy_host=www.baidu.com` → `http_code=200`；**不传 flag 默认关闭**（port 18080 `curl exit=7` connection refused，日志 `proxy-server` 行数 = 0）。
- 注：`TestNyaaFragmentDo` 在墙内本地网络下因 `nyaa.si` 整 IP TLS 全 RST 而失败，该测试在未改动 checkout 上同样失败，且 `ech` 包与 fragment 逻辑本版一行未碰；CI 上通过。

## v3.6.1

> **本次为 patch 版本**：`-all` 全代理模式从「仅命令行可用」升级为「托盘菜单可热切换」，不改变默认行为与既有配置语义，故 3.6.0 → 3.6.1。

### Features

- **托盘右键菜单新增「全代理模式：所有网站均走代理 (ALL, 即时生效)」，勾选 / 取消**热生效**，无需重启进程**（用户需求：`-all` 放到右键菜单里可选开启）:
  - **行为**：原先 `-all` 只能靠命令行开启且不在托盘中体现，本版把它做成菜单项（`TrayCmdAllMode`）。勾选后无视 `pac.txt` 白名单，所有站点一律经 `ech-proxy` 转发；取消勾选立即回到白名单分流。菜单勾选状态由 `SysProxyManager` 与 `AdScriptManager` 的真实状态推导，**永远不会与命令行 `-all` 出现「一边开一边没开」的分裂**。
  - **热生效机制**：新增 `SysProxyManager.RefreshPAC()`，用当前 `AllMode` 重新生成 PAC URL 并原子覆盖到系统代理上，并带上新的 `t` 时间戳，迫使 WinHTTP / WinINET 重新拉取脚本（不带时间戳会命中旧 PAC 缓存，表现为「勾了没反应」）。切换时同时翻转三处状态：`AdScriptManager.AllMode`（决定 `/proxy.pac` 生成全量 PROXY 还是白名单分流）、`SysProxyManager.AllMode`（决定 PAC URL 是否带 `?mode=all`）、系统 PAC 地址本身。
  - **不污染退出恢复栈**：PAC 模式下的热切换只覆盖 URL，**不 push `prevStates`**；否则用户在菜单里反复勾选几次，退出时的恢复栈就会被塞满一叠同样的 PAC 记录，`Pop` / `CleanupOnExit` 的语义随之失真。退出时仍按原有逻辑精确还原启动前的系统代理。
  - **不隐式改动用户设置**：`RefreshPAC` 在直连 / 全局 HTTP 代理模式下是 no-op，返回 `applied=false`，绝不偷偷把系统代理改成 PAC。唯一例外是**用户主动在直连状态下勾选 ALL**——此时顺带打开 PAC 模式，否则开关看起来毫无效果（否则用户会以为功能坏了）。
  - **启动期对齐**：新增 `ShouldRefreshPAC()`，启动时比对系统上实际生效的 PAC 与本次 `AllMode` 期望值（识别 `?mode=all` / `?global=1`）。若系统残留的是上一次运行的白名单版、而本次以 `-all` 启动（或反之），启动阶段补一次热刷新，避免「进程内已全代理、系统仍按旧 PAC 分流」的静默不一致。
  - **可观测性**：托盘悬停提示区分 `系统PAC自动分流` 与 `系统PAC全代理(ALL)`；开 / 关时各自弹出气泡通知并写入日志（`[PAC] Routing scope switched to ALL mode at runtime` / `switched back to PAC whitelist`）。

### Tests

- 新增 `win/allmode_test.go`，6 个用例覆盖：PAC 模式下开 / 关 ALL 会重写系统 PAC 且**恢复栈深度不变**；非 PAC 模式下 `RefreshPAC` 为 no-op 且不碰 driver；启动期「残留白名单版 PAC + `allMode=true`」被判定为需要刷新、刷新后不再误判；`pacIsGlobal` 对 `mode=all` / `global=1` / 无参 / 非法输入共 7 种 PAC URL 的识别；托盘 `HandleCommand(TrayCmdAllMode)` 端到端联动（三方状态同步翻转 + 菜单项 `Checked` + 系统 PAC 实际带 `mode=all`）；直连状态下勾选 ALL 会自动打开 PAC。

### Verification

- 本地：`go build ./...`、`go vet ./win/` 通过，`go test ./win/ ./echproxy/rewrite/` 全绿（含上述 6 个新用例）。
- CI 全绿（commit `971a01f`）：`Go CI & Smoke Test`（Linux & Windows 双目标 `go vet`、`-race` 全量测试、Windows 386/amd64/arm64 + Linux 386/amd64/arm64 + macOS 交叉编译、CLI 子命令验证）、`ech-proxy`（Win7 补丁 SDK 构建 Windows & Linux amd64/386 + 单测）。
- 注：`TestNyaaFragmentDo` 在本地墙内网络下会因 `nyaa.si` 连接被 reset 而失败，CI 上通过，与本版改动无关。

## v3.6.0

> **本次为 minor 版本**：新增「本地 `pac.txt` 优先」能力（新功能，非修复），故从 3.5.x 提升到 3.6.0；v3.5.33 / v3.5.34 是同一功能线的两个中间发布，内容已全部并入本版，功能上等价。

### Features

- **自定义本地 `pac.txt` 优先：文件存在即默认使用本地，否则回退在线**（用户需求：自定义本地 text 文件）:
  - **行为**：启动时按 `程序同目录/pac.txt` → `<dataDir>/pac.txt` → `<cwd>/pac.txt` 顺序探测，**只要命中就用本地文件**（完全离线、无需任何参数）；全部未命中才回退 `https://4545810.xyz/pac.txt`。判定与降级全部集中在新增的 `echproxy/rewrite/paclocal.go`（`ResolveWhitelistSource` / `DefaultLocalWhitelistCandidates` / `IsLocalWhitelistSource`），`AdScriptManager`、`ServerOptions`、`win/main.go`、`win/diag.go` 共用同一条解析路径，避免 CLI 与运行时各判一次导致口径分叉。
  - **热加载**：本地来源的后台刷新周期固定 30s（在线来源仍 30 分钟），保存文件约 30 秒内 `/proxy.pac` 即反映新清单，无需重启。
  - **优先级**：`-whitelist-url`（含 `ECH_PROXY_WHITELIST_URL`）显式指定时永远优先，本地文件不参与；新增 `-pac-file` 显式指定本地路径（`ECH_PROXY_PAC_FILE`）、`-no-local-pac` 忽略本地强制在线（`ECH_PROXY_NO_LOCAL_PAC`）。
  - **安全降级**：命中但内容非法（空文件 / HTML 错误页 / 超长 / 目录 / 解析全失败）的候选被跳过并打 WARN，继续尝试下一个、最终回退在线——坏文件不会把白名单清空成全部直连。
  - **缓存隔离**：本地来源既不读取也不写入 `<dataDir>/cache/pac.txt`（原逻辑启动时读该缓存，会把上次联网的旧名单顶掉用户刚放的本地文件），在线来源行为不变。
  - **可观测性**：启动横幅 `Routing Scope: PAC Whitelist (...)` 与启动日志、`/statusz` 的 `whitelist_kind`/`whitelist_path`/`whitelist_source`、`diag -test pac` 首行、`pac` 子命令的 `//` 前置注释均打印实际来源（`local-pac` / `explicit` / `remote`）与本地路径。

### Fixes & Improvements

- **修复本地 `pac.txt` 来源解析在畸形 `file://` 输入上的索引越界 panic**:
  - **根因**：`localWhitelistPath`（`echproxy/rewrite/paclocal.go`）在 `file://` 分支先 `strings.TrimPrefix` 再判 `len(p) > 1 && p[2] == ':'`。当剩余路径长度恰为 2 且以 `/` 开头时（例如显式传入 `-whitelist-url file:///x`），`p[2]` 直接下标越界，进程 panic。触发面是显式配置的错误输入，不是默认路径。
  - **修复**：改为 `s[len("file://"):]` 切片 + `len(p) >= 3` 前置长度判断；同时 `TrimPrefix` 区分大小写导致 `File://` / `FILE://` 混写落到裸路径分支的问题一并用小写前缀判定 + 原串切片解决。

### Tests

- 新增 `TestResolveWhitelistSourceLocalPriority`、`TestNewAdScriptManagerPrefersLocalPAC`、`TestNewAdScriptManagerLocalPACReloadInterval`、`TestDefaultLocalWhitelistCandidates`、`TestIsLocalWhitelistSource`、`TestLocalWhitelistPathEdgeCases`（`echproxy/rewrite/paclocal_test.go`，其中路径边界用例覆盖 10 种输入并含 `recover()` 断言不 panic）；
- 新增 `TestProxyPACUsesLocalPACTxt` / `TestProxyPACFallsBackToRemoteWhenNoLocalFile`（`echproxy/paclocal_engine_test.go`，验证 `/proxy.pac` 实际取本地清单、`/statusz` 读数）；
- 新增 `TestLocalPACFileFlagAndDiag`（`win/main_test.go`，验证 CLI 解析 + `diag -test pac` 与运行时同源）。

### Verification

- `go build ./...`、`go vet ./...`（含 `GOOS=windows amd64`+`386`）、`go test ./...` 通过；唯一失败 `TestNyaaFragmentDo` 为既有墙内网络型失败（`nyaa.si` 连接被 reset），与本版改动无关。
- CI 全绿：`Go CI & Smoke Test`（跨平台 `go vet`、`-race` 全量测试、Windows 386/amd64/arm64 + Linux 386/amd64/arm64 + macOS 交叉编译、CLI 子命令验证）、`ech-proxy`（Win7 补丁 SDK 构建 + 单测）、`goreleaser`、`release`（Android APK）。
- **实测（2026-11-12，WSL）**：同目录放 `pac.txt` 启动 → 启动日志 `[PAC] whitelist source: file:///…/pac.txt (kind=local-pac)`，横幅 `Routing Scope: PAC Whitelist (local pac.txt (…))`，`/proxy.pac` 的 `EXACT_HOSTS` 恰为本地域名；改文件 **34s** 后 `/proxy.pac` 与 `/statusz` 同步为新清单（热加载成立）；`-no-local-pac` 下即使同目录有 pac.txt 也变为 `kind=remote`、`whitelist_count=70`；`-pac-file` 指向不存在路径时降级在线且不 panic。
- **发布产物回验**：下载本版 `ech-proxy-linux-amd64` 后 sha256 与 `checksums.txt` 一致，跑起来 `/proxy.pac` 只含本地域名、`/statusz` 报 `whitelist_kind=local-pac`；`-whitelist-url file:///x` 不再 panic。

## v3.5.34

### Fixes & Improvements

- **修复本地 `pac.txt` 来源解析在畸形 `file://` 输入上的索引越界 panic**:
  - **根因**：`localWhitelistPath`（`echproxy/rewrite/paclocal.go`）在 `file://` 分支先 `strings.TrimPrefix` 再判 `len(p) > 1 && p[2] == ':'`。当剩余路径长度恰为 2 且以 `/` 开头时（例如显式传入 `-whitelist-url file:///x`），`p[2]` 直接下标越界，进程 panic。触发面是显式配置的错误输入，不是默认路径。
  - **修复**：改为 `s[len("file://"):]` 切片 + `len(p) >= 3` 前置长度判断；同时 `TrimPrefix` 区分大小写导致 `File://` / `FILE://` 混写落到裸路径分支的问题一并用小写前缀判定 + 原串切片解决。
  - **验证**：新增 `TestLocalWhitelistPathEdgeCases` 覆盖 10 种输入（`file://`、`file:///`、`file:///x`、`file:///C:/dir/pac.txt`、`FILE:///tmp/pac.txt`、`File:///tmp/pac.txt`、`https://…`、`HTTP://…`、裸绝对路径等），含 `recover()` 断言不 panic；`go build ./...` / `go vet ./...` / `go test ./...` 通过，唯一失败 `TestNyaaFragmentDo` 为既有墙内网络型失败。CI（`ech-proxy` 与 `Go CI & Smoke Test`）双绿，含 Windows 386/amd64/arm64 + Linux/macOS 交叉编译与 `-race` 全量测试。
  - **实测（2026-11-12，WSL）**：`-pac-file /nonexistent/pac.txt` 且目录内无 pac.txt 时，启动不 panic、来源降级为 `https://4545810.xyz/pac.txt (kind=remote)`、`whitelist_count=70`；同目录有 pac.txt 时仍优先本地（`kind=local-pac`）。

## v3.5.33

### Fixes & Improvements

- **自定义本地 `pac.txt` 优先：文件存在即默认使用本地，否则回退在线**（用户需求：自定义本地 text 文件）:
  - **行为**：启动时按 `程序同目录/pac.txt` → `<dataDir>/pac.txt` → `<cwd>/pac.txt` 顺序探测，**只要命中就用本地文件**（完全离线、无需任何参数）；全部未命中才回退 `https://4545810.xyz/pac.txt`。判定与降级全部集中在新增的 `echproxy/rewrite/paclocal.go`（`ResolveWhitelistSource` / `DefaultLocalWhitelistCandidates` / `IsLocalWhitelistSource`），`AdScriptManager`、`ServerOptions`、`win/main.go`、`win/diag.go` 共用同一条解析路径，避免 CLI 与运行时各判一次导致口径分叉。
  - **热加载**：本地来源的后台刷新周期固定 30s（在线来源仍 30 分钟），保存文件约 30 秒内 `/proxy.pac` 即反映新清单，无需重启。
  - **优先级**：`-whitelist-url`（含 `ECH_PROXY_WHITELIST_URL`）显式指定时永远优先，本地文件不参与；新增 `-pac-file` 显式指定本地路径（`ECH_PROXY_PAC_FILE`）、`-no-local-pac` 忽略本地强制在线（`ECH_PROXY_NO_LOCAL_PAC`）。
  - **安全降级**：命中但内容非法（空文件 / HTML 错误页 / 超长 / 目录）的候选被跳过并打 WARN，继续尝试下一个、最终回退在线——坏文件不会把白名单清空成全部直连。
  - **缓存隔离**：本地来源既不读取也不写入 `<dataDir>/cache/pac.txt`（原逻辑启动时读该缓存，会把上次联网的旧名单顶掉用户刚放的本地文件），在线来源行为不变。
  - **可观测性**：启动横幅 `Routing Scope: PAC Whitelist (...)` 与启动日志、`/statusz` 的 `whitelist_kind`/`whitelist_path`/`whitelist_source`、`diag -test pac` 首行、`pac` 子命令注释均打印实际来源（`local-pac` / `explicit` / `remote`）与本地路径。
  - **验证**：`go build ./...`、`go vet ./...`、`go test ./...` 通过；唯一失败 `TestNyaaFragmentDo` 为既有墙内网络型失败（与本次改动无关）。新增回归测试 `TestResolveWhitelistSourceLocalPriority`、`TestNewAdScriptManagerPrefersLocalPAC`、`TestNewAdScriptManagerLocalPACReloadInterval`、`TestDefaultLocalWhitelistCandidates`、`TestIsLocalWhitelistSource`（`echproxy/rewrite/paclocal_test.go`）、`TestProxyPACUsesLocalPACTxt` / `TestProxyPACFallsBackToRemoteWhenNoLocalFile`（`echproxy/paclocal_engine_test.go`）、`TestLocalPACFileFlagAndDiag`（`win/main_test.go`）。
  - **实测（2026-11-12，WSL，`./ech-proxy` + 同目录 pac.txt，监听 127.0.0.1:18443）**：启动日志 `[PAC] whitelist source: file:///tmp/pacsmoke/pac.txt (kind=local-pac)`、横幅 `Routing Scope: PAC Whitelist (local pac.txt (/tmp/pacsmoke/pac.txt))`；`/proxy.pac` 的 `EXACT_HOSTS` 恰为本地两条域名；把 pac.txt 改成一条后 34s 内 `/proxy.pac` 变为 `{"hot-reload.example.net":true}` 且 `/statusz` `whitelist_count` 1 → 热加载成立；`-no-local-pac` 下即使同目录有 pac.txt，来源变为 `https://4545810.xyz/pac.txt (kind=remote)`、`whitelist_count=70`（在线清单）；`diag -test pac` 报 `kind=local-pac` 并命中本地域名。

## v3.5.32

### Fixes & Improvements

- **修复 CONNECT MITM 叶子证书缺失吊销信息导致 Windows/schannel 拒绝连接**（根因修复）:
  - **根因**：`certstore` 生成的本地 CA 与叶子证书仅含 KeyUsage / BasicConstraints / SKI / AKI(/SAN)，**不含 CRL Distribution Points（2.5.29.31）与 Authority Information Access（1.3.6.1.5.5.7.1.1）**。Windows schannel 对缺少吊销点的证书返回 `CERT_TRUST_REVOCATION_STATUS_UNKNOWN`，导致开启吊销校验的客户端（curl/schannel、.NET、部分浏览器）在 CONNECT MITM 握手时直接拒绝证书，站点无法加载。`curl --ssl-no-revoke` 可绕过 → 证明 SAN/网络/站点均正常，唯一缺陷即吊销信息缺失。
  - **修复**：叶子证书现在携带 `CRLDistributionPoints = http://127.0.0.1:<port>/crl`；代理在其明文 HTTP 监听上新增 `/crl` 与 `/ca.pem` 端点，分别提供**本地 CA 签名、无任何吊销条目的空 CRL**（`Store.CRL()`，经 `x509.CreateRevocationList`）与根证书 PEM（AIA）。CA 原本即带 `KeyUsageCRLSign`，可直接签发 CRL。`Store.SetCRLBaseURL` 在监听端口绑定后由服务端调用（`server.go`），仅 PAC 主线（明文 + CONNECT MITM）启用；443 方案为 TLS 监听且不提供 /crl 路由，保持旧行为不变。
  - **验证**：`/crl` 返回 `application/pkix-crl` 的合法空 CRL（可解析、由 CA 正确签名、0 吊销条目）；叶子证书 CRL DP 存在；`curl --proxy http://127.0.0.1:8443 https://icdn.123av.me/`（**不带** `--ssl-no-revoke`）由之前的 `exit 60 CERT_TRUST_REVOCATION_STATUS_UNKNOWN` 改为返回 `302`，`123av.me` → `302`、`www.123av.me` → `301`，吊销校验全部通过。新增回归测试 `TestCRLAndCRLDP`（`crl_test.go`）。
  - **验证**：`go build ./...`、`go vet ./...`、`go test ./...` 全绿；唯一失败 `TestNyaaFragmentDo` 为既有墙内网络型失败（`nyaa.si` 无 v4 记录），与本次改动无关。

## v3.5.31

### Fixes & Improvements

- **处理 issue #39–#47（安全 / 兼容 / 资源 / 清理 + CONNECT MITM 内 WebSocket）**:
  - **#39** `GET /proxy.pac?fallback=` 不再改写服务端全局兜底代理：`fallback` 仅用于生成的 PAC 文本，删除无鉴权 GET 上的 `SetFallbackProxy` 全局副作用（`portal.go` + 回归测试 `TestProxyPACFallbackQueryDoesNotMutateGlobalFallback`）。
  - **#40** 原域名（PAC/443）`Resolve` 的 IPMode 留空，交给 `resolveEffectiveIPMode` 回退全局 `ip_mode`，使 `-6` / `-dual` / 托盘切换真正生效（`config.go` + `TestResolveOriginalDomainLeavesIPModeEmpty`）。
  - **#41** 引导 DoH：强制校验证书链（去掉 `InsecureSkipVerify`）；主端点 `1.1.1.1` / `1.0.0.1` 优先（800ms 窗口），国内端点仅作最后兜底串行启用、不再与主端点并发竞速；主端点不可达进入 10 分钟冷却；可用 `ECH_PROXY_DISABLE_DOMESTIC_BOOTSTRAP=1` 彻底禁用兜底（`netdial.go` + `TestDomesticBootstrapFallbackGate`，README 同步说明）。
  - **#42** `win/diag.go` 不再使用 Go 1.23+ 的 `http.ParseSetCookie`，改用本仓库 `cookie.ParseSetCookie` 兼容实现，恢复 `scripts/downgrade-go1214.sh` 可编译性（`cookie.go` / `diag.go` + `TestParseSetCookieCompat`）。
  - **#43** CONNECT MITM 内支持 WebSocket：识别 `Upgrade: websocket`，原样保留逐跳头转发升级请求，`101` 后转入双向字节流 relay；新增 `ech.DialRawTLS`（DoH + uTLS + ClientHello 分片）作为上游原始连接（`connect.go` / `sni.go` + 3 个回归测试）。
  - **#44** 正常退出不再连续两次 `DumpMemory`；`mem_dump` / heap / goroutines 产物按数量轮转（保留最新 5 份），`CleanLogs` 一并清理这些诊断文件（`win/main.go` / `memdump.go` / `logger.go` + `TestPruneMemDumpsKeepsLatest`）。
  - **#45** SNI 连接池与 IP 缓存满容量时按 LRU / 最早过期淘汰，不再随机删并 `CloseIdleConnections` 误伤热点池；`TunnelLimiter` 计数归零删除 peer 条目；`AuthConfig.failures` 达到阈值清扫过期条目（`sni.go` / `connect.go` + 2 个回归测试）。
  - **#46** 停止后台每 30 分钟拉取 `adult.txt`（广告注入已停用），`RefreshOnce` 只刷 `pac.txt` 白名单；成人清单改为按需显式 `RefreshAdultSitesOnce`（`adscript.go` + 测试更新）。
  - **#47** flutter `apiProxyHandler` 复用包级共享 `http.Client`：`Transport` 改为 `netdial.TransportWithIPMode("dual")`（DoH 解析 + 连接池复用），不再每请求新建 client / 走系统 UDP 53（`flutter/main.go`）。
  - **验证**：`go build ./...`、`go vet ./...`（含 `GOOS=windows amd64/386`）、`go test ./...` 与关键包 `-race` 全绿；唯一失败 `TestNyaaFragmentDo` 为**改动前即存在**的墙内网络型失败（`connection reset`），与本次改动无关（RELEASE.md v3.5.29 段已记录同一基线失败）。

## v3.5.30

### Fixes & Improvements

- **彻底取消「按响应分类判定路由拒绝」：只要上游有 HTTP 响应就原样透传，只有传输层失败（RST / 超时 / 无响应 / 证书错误）才换通道**:
  - **v3.5.29 的口径被推翻**：v3.5.29 只把「`403` + `cf-mitigated: challenge`」从路由拒绝里放行，但仍保留了按状态码/响应头分类的 `isCloudflareRouteRejection`（`403` 无质询标记、`521/522/523/525/530/421` 仍会被当作拒绝丢弃并换通道）。这仍然可能在响应已经返回时把页面吞掉——任何 `403`/`5xx` 都是 Cloudflare 或源站给出的**真实响应**，浏览器应当看到它（质询页可以解、拒绝页可以展示原因），而不是由代理猜"这不是正常响应"然后丢弃。
  - **新口径**：`RoundTrip` / `raceModes` 的每一条通道，**`err == nil` 即透传并缓存该通道**；只有 `err != nil`（连接被 RST、超时、无响应、证书校验失败）才走下一通道或并发竞速。`isCloudflareRouteRejection` 整体删除，连带 v3.5.29 新增的 `route_rejection_test.go` 一并移除。
  - **实测（2026-10-27，WSL，443 方案监听 127.0.0.1:443，非 headless Chromium + `MAP forums.e-hentai.org 127.0.0.1` + 忽略本地 CA）**：`GET /` → `403` 质询页透传 → `POST /cdn-cgi/challenge-platform/.../fo/...` `200` ×2 → `POST /` `200` → 标题 `E-Hentai Forums`；`cf_clearance` / `ipb_session_id` 均为 `Domain=.e-hentai.org` 原样透传。

## v3.5.29

### Fixes & Improvements

- **Cloudflare 托管质询（`403` + `cf-mitigated: challenge`）不再被当成路由拒绝丢弃——PAC / 443 下 CF WAF 站点恢复可用**:
  - **现象**：真实浏览器直连 `https://forums.e-hentai.org/` 正常；开启 PAC / 443 后同一站点拿不到质询页，日志只剩 `all transport modes failed ... race: cloudflare route rejection status 403`，浏览器侧表现为 502 或永远 403。
  - **根因**：`isCloudflareRouteRejection` 把 `403` 且带 `cf-mitigated: challenge` 的响应当作「CF 边缘不认识该 Host」的路由拒绝（该分支由 49e15bb 引入）。但质询页是**正常业务响应**，必须原样交给浏览器执行 JS 去解；一旦被吞掉，代理会依次回退 fragment / sni，而这些通道在被墙线路上直接 RST，最终 `all transport modes failed`——质询根本没机会发生。
  - **修复口径**：`403` 只在**不带** `cf-mitigated: challenge` 时才算路由拒绝（真正的域前置拒绝）；带质询标记的 403 原样上行。改动位置 `echproxy/ech/sni.go` 的 `isCloudflareRouteRejection`，`echproxy/ech/route_rejection_test.go` 覆盖三种情形（challenge 403 放行 / 普通 403 兜底 / 521-530、421 仍判拒绝）。
  - **本机实测（2026-10-27，WSL，443 方案二进制直接监听 127.0.0.1:443，Chromium 非 headless，`MAP forums.e-hentai.org 127.0.0.1` + 忽略本地 CA 证书）**：

    | 观测点 | 修复前（v3.5.28） | 修复后 |
    |---|---|---|
    | `GET /` | `all transport modes failed ... route rejection status 403`（无质询页） | `403 Forbidden`（质询页原样到达浏览器） |
    | `POST /cdn-cgi/challenge-platform/.../fo/...` | 从未发生 | `200`（两次） |
    | 质询完成后 `POST /` | 未发生 | `200` |
    | 页面标题 | 错误页 | `E-Hentai Forums`（完整论坛首页） |
    | Cookie | — | `cf_clearance` / `ipb_session_id` 均为 `Domain=.e-hentai.org`，原样透传未改写 |

  - **边界**：本改动只影响「响应分类」，不碰 Cookie 处理——PAC / 443 仍按 v3.5.27 的口径原样透传请求与 `Set-Cookie`；8443 门户方案的 Jar 路径未改动。`TestNyaaFragmentDo` 在本机与基线同样失败（nyaa.si 对该出口 RST），与本改动无关。

## v3.5.28

### Fixes & Improvements

- **把「原域名模式不改写 Set-Cookie」变成可复现的验收测试，并公开实测对照数据**:
  - v3.5.27 的修复本身未改动一行生产代码，本版只补一件事：一条**能被证伪**的验收测试。新增 `echproxy/live_passthrough_acceptance_test.go`，默认 `t.Skip`，只有显式 `ECH_LIVE_ACCEPTANCE=1` 才访问真实 pixiv 上游，因此不进入 CI 常规路径；
  - **断言内容**：经 `New443Engine` 打真实 `https://www.pixiv.net/` 与 `https://accounts.pixiv.net/login`，要求所有带 `Domain` 属性的 `Set-Cookie` 其域**不得等于请求宿主**（改写即失败），且必须观察到至少一条父域 `pixiv.net`，同时 `Cross-Origin-Opener-Policy` 必须保留；
  - **闸门有效性实测**：同一测试文件在 `v3.5.26` 上运行 **FAIL**（`Set-Cookie Domain was rewritten to the request host "www.pixiv.net"`），在 `v3.5.27` 上 **PASS**（4.67s，两个子用例全绿）。不是只会在新代码上通过的装饰性测试；
  - **本机实测对照（2026-10-23，Windows，443 本地模式，同一台机器同一时刻先后跑两个 release 二进制）**：

    | 观测点 | v3.5.26 | v3.5.27 / v3.5.28 |
    |---|---|---|
    | `www.pixiv.net` 的 `PHPSESSID` | `Domain=www.pixiv.net` ❌ | `Domain=.pixiv.net` ✅ |
    | `accounts.pixiv.net/login` 的 `PHPSESSID` | `Domain=accounts.pixiv.net` ❌ | `Domain=.pixiv.net` ✅ |
    | 登录会话能否带到 `www.pixiv.net` | 不能（父域被裁成子域） | 能 |
    | 浏览器 `Cookie` 头顺序 `zz=1; aa=2; mm=3` | 被重排为 `aa; mm; zz` ❌ | 逐字透传 ✅ |
    | `Cross-Origin-Opener-Policy` | 被剥离 ❌ | `same-origin` ✅ |
    | `OPTIONS` 预检 | 本地 `204 No Content` + 合成 CORS 头 ❌ | 转发上游（pixiv 返回 `405`）✅ |
    | `Access-Control-Request-*` | 被剥离 ❌ | 原样透传 ✅ |

  - 结论：v3.5.26 的「登录成功但跳回仍显示未登录」由 `Domain` 被改写直接导致——登录发生在 `accounts.pixiv.net`，会话 cookie 被裁到该子域，`www.pixiv.net` 收不到；v3.5.27 起父域原样保留，跨子域登录握手成立。

## v3.5.27

### Fixes & Improvements

- **原域名模式（PAC / 443）彻底停止改写 Set-Cookie 与拦截 Cookie 头（代码级根治）**:
  - **根因分析**：`ProxyHandlerWithConfig` 此前对所有宿主一视同仁——请求侧 `SaveClientCookies` 把浏览器 Cookie 灌进内存 `DefaultJar` 再 `ApplyToRequestWithPriority` 重排序并 `Header.Set("Cookie", ...)` 回写；响应侧 `RewriteSetCookieHeaders` 把上游 `Domain=.pixiv.net` 无条件替换成当前宿主（`accounts.pixiv.net`），并在 HTTP 模式下剥掉 `Secure`。在原域名模式下代理用的就是上游真实域名与真实证书，这两步纯属自毁：父域 Cookie 被裁成子域、登录态在 `www` 与 `accounts` 之间断链，且浏览器写入的条目被代理的字母序重排覆盖；
  - **判定口径**：统一为 `config.IsOriginalDomainMode(host)`（非 8443 门户域名即原域名模式），请求侧与响应侧共用同一个布尔值，不再各处重复推导；
  - **请求侧**：原域名模式下改走 `rewrite.CopyRawHeaders` 全量透传，不再 `SaveClientCookies`、不再 `Seed` 预置 Cookie、不再 `ApplyToRequestWithPriority`，浏览器原始 `Cookie` 头的内容与顺序原样上行；同时不再覆写 `Referer`、不再套用 `uc.Headers` 请求头规则；
  - **响应侧**：`prepareResponseHeaders` 在原域名模式下直接 `CopyRawHeaders` 后返回，`RewriteSetCookieHeaders` 整条路径不可达——`Set-Cookie` 的 `Domain` / `Secure` / `SameSite` 与 `Location` / `CSP` / `COOP` / `ETag` / `Vary` 一律保持上游原样；`SaveResponseCookies`、自我重定向熔断、孤儿 304 重拉的 Cookie 写入点全部加上 `!origDomainMode` 闸门，内存 CookieJar 在原域名模式下彻底退出链路；
  - **预置 Cookie 隔离**：`seedCookiesFromConfig` 只为门户域名条目播种，`certs/*/pixiv_cookie.txt` 之类不再污染原域名模式；
  - **OPTIONS 预检**：`New443Engine` 摘除 `corsMiddleware`，`corsMiddleware` 自身在原域名模式（且非本地管理宿主）下直接 `c.Next()`——预检请求转发上游，不再被本地 204 短路，`Access-Control-Allow-*` 也不再由代理合成；
  - **响应体**：`needsBodyRewrite` 在原域名模式下一律返回 `false`，直接流式直传，不缓冲、不注入、不改写；
  - **请求体可重放**：`RoundTrip` 增加 `ensureReplayableBody`，分片 / SNI 伪装 / ECH 各通道切换前 `rewindRequestBody`，`ProxyHandler` 对所有请求（不再限于明文 HTTP）统一缓冲并 `attachReplayBody`——修复多通道降级重试时 `POST` 表单与登录请求体已被读空、上游收到空 body 的问题；
  - **预检头误剥离**：`isCORSOrSecurityHeader` 不再把 `Access-Control-Request-Method` / `Access-Control-Request-Headers` 当受限头剥离；
  - **回归测试**：新增 `TestOriginalDomainModeFullPassthroughCookiesHeadersRedirectsAndStream`——预置脏 Cookie 进 Jar，断言 `Set-Cookie`（含 `Domain=.pixiv.net; secure`）逐字节不变、`Location`/`CSP`/`COOP` 不丢、浏览器 `Cookie` 头顺序不被重排、`OPTIONS` 预检上行、响应体流式直出；`TestPassthrough...` 中原先断言 `Vary` 被追加 `Origin` 的用例同步改为断言 `Vary` 原样保留。

## v3.5.26

### Fixes & Improvements

- **彻底修复 Pixiv 图片加载一段时间后停止加载的问题（客户端请求取消误杀 H2 连接池与 IP 缓存）**:
  - **根因分析**：用户在 Pixiv 滚动浏览瀑布流时，浏览器会频繁因视图移动而主动取消部分离屏缩略图请求（`context.Canceled`）。在 `roundTripUTLS` 中，该正常取消信号被误当成底层传输网络错误处理，触发了 `delete(utlsH2Trans, cacheKey)` 销毁整个 H2 多路复用连接池，并调用 `delete(ipCache, host+"|"+normMode)` 清空 IP 缓存；导致同一 TCP 管道上所有正在并发传输的其余大图全部被断流腰斩，且后续请求遭遇 DoH 拥塞与重解析超时，表现为“图片加载一段时间后全部停止”；
  - **修复连接池与缓存保护**：在 `roundTripUTLS` 中显式拦截 `errors.Is(err, context.Canceled)` 与 `req.Context().Err()`，绝不因客户端切页/取消而淘汰连接池，更不删除有效 IP 缓存；遇到取消请求时立即退出，不再使用已取消上下文串行遍历剩余 IP；
  - **移除过激的 H2 ReadIdleTimeout 杀连接机制**：移除 `http2.Transport` 中 `ReadIdleTimeout: 10s` 与 `PingTimeout: 5s` 限制（用户停顿查看大图超过 10 秒即被反代或本地 Ping 失败强行断开）；将空闲连接保活时间放宽至 90 秒，并将 H1 连接池并发上限从 16 提升至 64，彻底保障 Pixiv 图片长期持续稳定加载。
- **三路穿透机制全链路闭环降级（Fragment 分片 -> SNI 伪装 -> ECH 全覆盖，绝不半途放弃）**:
  - **根因分析**：此前在智能路由 `RoundTrip` 中，针对非 Cloudflare 站点（如 `nyaa.si` 等），一旦首选 `FragmentDo` 失败，代码因担心证书不匹配而直接硬编码 `return nil, errFrag` 退出，彻底阻断了后续 SNI 伪装通道；
  - **修复**：全链路打通三级平滑降级——`FragmentDo`（单连接分段）失败后立即无感尝试 `SNIFrontDo`（使用 `ConsistentDefaultSNIForHost` 轮换 Apple / Microsoft 等顶级高信誉伪装域名），若仍失败再尝试 `Do`（ECH 隧道）或并发竞速，三个方法依次尝试，绝不半途放弃。
- **分片引擎升级为 TCP 报文级分片（`newTCPFragmentConn`）**:
  - 将 `FragmentDo` 底层由旧版的拆分 2 条 TLS Record 彻底重构为 TCP 报文段分片（保持单条完整 TLS 记录头结构）；既能将 TCP 载荷中的 SNI 明文打碎绕过 GFW DPI 审查，又能 100% 兼容 DDoS-Guard、Cloudflare 等各类严苛反代。
- **新增上游本地代理（v2ray 10809 / Clash 7890）自动无感逃逸托底机制**:
  - 在 `ProxyHandlerWithConfig` 中增加直连失败自动托底逻辑。当直连分片遭遇 GFW 临时 IP 封锁或丢包超时时，自动捕获 Windows 既有的本地代理现场（如 v2rayN `127.0.0.1:10809`），在毫秒级内透明向本地上游代理重试请求，绝对杜绝浏览器掉入 PAC 的 `DIRECT` 导致 20 秒超时黑洞（`ERR_CONNECTION_TIMED_OUT`）。

## v3.5.25

### Fixes & Improvements

- **修复 386 冷资产自动更新下载超时失败（唯一可用镜像等槽位 + 单候选预算不足）**:
  - **现象（v3.5.24 CI 产物实测，2026-10-22 Windows/国内网络）**：amd64 模块 `-update` 端到端成功（41s，`Update staged successfully`，目标文件被替换为真实 release 二进制，哈希一致）；386 模块 `-update` 失败——exit=1、112s、`download .../ech-proxy-windows-386.exe: context deadline exceeded`；
  - **根因（时序拟合）**：`ghproxy.imciel.com` 排候选第 4 位，二进制竞速并发度为 3，前 3 个挂死候选占槽——它先白白等待约 22s 才拿到槽，随后自身 90s 单候选超时在 112s 处耗尽。amd64 资产在镜像上是热文件（17.7s 下完 18.8MB）故 41s 成功；386 资产是冷文件，镜像需回源拉取，实测超过 90s——不是槽位饿死（修复已按设计工作），而是冷文件拉取时间超过单候选预算；
  - **候选顺序再调整**：`ghproxy.imciel.com` 提至首位——实证它是国内唯一能完成下载的镜像，置首位后 t=0 即占槽，不再浪费 22s 等槽时间；竞速语义不变，其他网络上最快的成功候选仍先返回；
  - **二进制超时预算放宽**：单候选 90s → 150s、总超时 180s → 300s，为冷资产镜像回源拉取留足时间（文本类资源仍为 25s/45s 不变）；
  - **硬性回归测试**：`TestGitHubFetchCandidatesOrder` 新增断言——`ghproxy.imciel.com` 必须为首候选，旧顺序下测试如预期失败。
- **修复 config/whitelist 等非 GitHub 资源被误送进 GitHub 镜像竞速导致 `check`/`hosts-print` 时好时坏**:
  - **根因（v3.5.25 CI 产物 function 测试实证）**：`FetchBytes` 用整串 `strings.Contains` 判定 GitHub 资源，而 `DefaultUpstreamConfigURL` 的查询串里带有 `proxy_host=raw.githubusercontent.com`——非 GitHub 资源被误判，镜像前缀后只会得到 404/超时。实测同一 config URL：amd64 `check` 2.3s 成功、`-check-config` 18.8s 失败、386 `check` 15.8s 失败、`hosts-print` 时好时坏（48 条目 vs 缓存回退 15 条目）；而该 config 主机直连实测 200/2.0s 完全可达；
  - **修复**：新增 `isGitHubResourceURL` 按**主机名**判定（github.com / *.github.com / githubusercontent.com / *.githubusercontent.com），非 GitHub 主机一律走直连通道；
  - **硬性回归测试**：`TestIsGitHubResourceURL` 锁定查询串误判用例，旧 substring 逻辑下测试如预期失败。

## v3.5.24

### Fixes & Improvements

- **修复自动更新下载 100% 超时失败（镜像竞速槽位饿死）**:
  - **根因（实证定位，2026-10-22 Windows/国内网络，独立诊断 exe 逐段复现）**：`FetchBytes` 对 GitHub 二进制资产的 5 路竞速中，直连 `github.com` 排在首位且在该网络 TCP 层即被阻断（i/o timeout）；二进制下载 `maxConcurrent=2`，排在前面的挂死候选各占槽最长 90s，而唯一可完成下载的镜像 `ghproxy.imciel.com` 排第 5 位，永远抢不到槽——总超时（150s）先到，更新下载必然失败（实测 150001ms 整点超时；同一文件单走该镜像 17.7s 即可下完 18.8MB）；
  - **候选顺序重构**：新增 `gitHubFetchCandidates`，4 个国内镜像一律排在直连之前，直连降至末位（海外无镜像用户仍保留该通路，且不再给国内用户增加等待）；
  - **二进制并发度 2 → 3**：保证挂死候选不会饿死唯一可用镜像；峰值内存控制在 3×18.8MB≈56MB；
  - **二进制总超时 150s → 180s**：为冷启动解析（约 28s）+ 下载（约 18s）留出余量；
  - **硬性回归测试**：`TestGitHubFetchCandidatesOrder` 锁定候选顺序（直连必须最后），旧顺序下测试如预期失败；
  - **端到端验证（CI 产物实测）**：`ech-proxy-windows-amd64.exe -update` 全链路——抓取 checksums.txt → 比对哈希 → 竞速下载 → sha256 校验 → 暂存 → 退出时替换自身。

## v3.5.23

### Fixes & Improvements

- **解决 Workbox Service Worker 预缓存 Source Map 403 导致的前端崩溃 (`bad-precaching-response`)**:
  - 针对 `www.iwara.tv` 等网站注册的 Service Worker（如 `workbox-*.js`）在后台预缓存 `.map` 文件（如 `chunk-163.*.js.map`）遭遇上游 CDN / WAF 403 Forbidden、404 Not Found 或网络异常的问题；
  - 代理层针对 `.js.map`、`.css.map`、`.map` 请求进行智能识别并返回标准空 Source Map JSON（`{"version":3,"sources":[],"mappings":""}`，状态码 200 OK 并附加标准 CORS 标头与长效缓存），使前端 Service Worker 顺利安装就绪，彻底杜绝控制台抛出 `bad-precaching-response` 未捕获异常。
- **根治 CI 发布阶段 GoReleaser 与 Release 竞态冲突（`HTTP 422 tag_name already_exists`）**:
  - 在 `release.yml` 任务中增加等待机制，协同 GoReleaser 优先完成桌面端二进制构建与 GitHub Release 创建；并在 `release.yml` 中修正 bash 双引号反引号转义缺陷；
  - 在 `.goreleaser.yaml` 中配置 `mode: append` 与 `replace_existing_artifacts: true`，杜绝重复发布或并行构建时导致的 422 校验失败，实现 CI 全链路 100% 稳定通行。

## v3.5.22

### Fixes & Improvements

- **彻底修复全局网站访问超时（`ERR_CONNECTION_TIMED_OUT`）与并发引导死锁**:
  - **根除 Bootstrap DoH 通道竞速死锁（Deadlock）**：修复 `resolveViaBootstrapDoH` 中并发竞速端点在获胜者取消上下文后，其余协程命中 `raceCtx.Done()` 导致未向结果 channel 发送数据而引发接收循环永久卡死的致命死锁；优化为缓冲通道安全解耦与胜出即时响应，对所有域名均并发竞速 5 节点（Cloudflare/阿里云/DNSPod），15ms 秒级就绪；
  - **恢复 Fragment 单连接分片为主线首选**：纠正误将 Cloudflare 节点判定为首选 ECH 直连的严重退化（国内 GFW 全面阻断并丢弃 ECH 握手包，导致单次请求串行超时 30 秒击穿浏览器超时阈值）；主线探测坚定以单连接 TLS 记录分片（`FragmentDo`）直通源站，秒级穿透 GFW SNI 审查；
  - **保留并透传 Cloudflare 403 挑战（Turnstile / Captcha）**：修复 `isCloudflareRouteRejection` 误将 `FragmentDo` / `SNIFrontDo` 接收到的 `cf-mitigated: challenge` 判为路由故障而丢弃的缺陷；允许合法 403 人机验证页面透传给浏览器进行交互验证；
  - **DoH 三级兜底直连**：`QueryDoH` 在首选（`4545810.xyz`）与次选（`1.1.1.1`）均超时受阻时，自动回退请求阿里云无污染 HTTPS 解析（`223.5.5.5/resolve`），确保在极端断连下域名解析 100% 成功；
  - **单 IP 拨号超时收紧与坏连接淘汰**：将 `dialUTLSOnce` 的 TCP 单 IP 连接超时收紧至 3.5s、TLS 握手超时至 5s，多 IP 节点遭遇死 IP 时毫秒级切换下一个候选 IP；遭遇错误时彻底清理对应的 H2/H1 传输池缓存，杜绝坏连接复用引发的连锁超时。

## v3.5.21

### Fixes & Improvements

- **彻底修复 Bootstrap DoH 单点死锁、PAC 启动竞态与连接超时重试放大**:
  - **Bootstrap DoH 多路兜底与自解析竞速**：在 `resolveViaBootstrapDoH` 中保留 1.1.1.1 / 1.0.0.1 的同时，集成 223.5.5.5 / 223.6.6.6（阿里云 DoH）与 1.12.12.12（DNSPod DoH）作为兜底节点；在解析首选 DoH 节点自身（4545810.xyz）时并发全路竞速，彻底打破国内网络下 1.1.1.1:443 丢包导致的全局 DNS 死锁；
  - **PAC 本地落盘缓存与变更系统通知**：`AdScriptManager` 成功拉取 `pac.txt` 后持久化缓存至本地 `cache/pac.txt`，启动时同步读取本地缓存秒级就绪；拉取失败时保留上一次有效白名单；`RefreshWhitelistOnce` 首次拉取成功或规则更新时触发回调调用 `sysProxyMgr.SetMode(SysProxyPAC)` 刷新 `?t=` 时间戳通知 Windows 与浏览器重新加载最新 PAC；`/proxy.pac` 响应头加入 `Cache-Control: no-store, no-cache, must-revalidate`；
  - **调整启动顺序**：先以 `ServeAsync()` 启动后台服务并开始监听处理，再通知系统设置 PAC 模式，杜绝启动初期返回空规则竞态；
  - **优化智能路由探测与 Cloudflare 403 规避**：对 Cloudflare 节点优先采用原生 ECH 隧道直通，避免 TLS 记录分片触发 Cloudflare WAF 403 挑战与国内 Anycast 黑洞超时；`isCloudflareRouteRejection` 统一拦截所有模式下的 403 challenge 与 5xx 响应；
  - **dialUTLSWithWrapper 超时快速跳过**：仅当遭遇 TLS 协议层拒绝（如 `tls:`、`handshake failure` 等）时才对同 IP 降级尝试 TCP 分段与 Firefox 指纹；若首次拨号即为 TCP 连接/握手超时，立即跳过该 IP，彻底消除单个死 IP 串行 3 次重试累计 30 秒的延迟放大；
  - **更新器 GitHub 镜像全面注入 TLS 分片**：更新镜像候选列表引入高速可用节点（`gh-proxy.com`、`ghfast.top`、`gh.llkk.cc`、`ghproxy.imciel.com`），并对所有镜像请求统一应用 ClientHello TLS 分片，杜绝 GFW 针对镜像域名 SNI 的审查阻断；识别 `.443` 文件名准确匹配对应更新资产。

## v3.5.20

### Fixes & Improvements

- **彻底根治 DoH 自解析协程爆炸风暴（Goroutine Fork-Bomb）与相互递归 4~5GB 内存耗尽**:
  - **DoH 自解析重入守卫**：在 `netdial` 中新增 `WithInsideDoH` / `IsInsideDoH` 上下文标记与 `isSelfDoHHost` 短路机制，处于 DoH 请求内部拨号或解析 DoH 自身域名时直接走 IP 直连的 Bootstrap DoH（`1.1.1.1` / `1.0.0.1`），彻底阻断无限递归派生数十万协程导致的内存暴涨；
  - **切断 ResolveHostIPsByMode 与 ResolveIPs 双向递归环路**：兜底调用严格直接走 `ResolveViaBootstrapDoH`，切断相互调用环路；同时过滤 DoH 返回的 `127.0.0.1` / `0.0.0.0` 污染地址防代理自连死循环；
  - **Singleflight 并发合并与受限淘汰缓存**：在域名解析、ECH 配置获取与 Bootstrap DoH 中全面接入 Singleflight 并发请求合并（冷启动数十并发合并为 1 次请求）与容量/TTL 淘汰，复用长连接；
  - **根治 `http.Transport.Clone()` 泄漏与连接池膨胀**：`PlainHTTPDo` 直接复用共享传输客户端，`doDohRequest` 按目标池化复用 Transport；
  - **大响应体流式复用与并发下载限流**：`proxy` 与 `CONNECT` 隧道统一通过 32KB 缓冲池复用，规则重写增加快速跳过零拷贝，二进制更新下载并发度限制为 2。

## v3.5.19

### Fixes & Improvements

- **退出与实时转储各模块内存占用诊断（Memory & Module Dump）**:
  - **退出时自动 Dump 诊断报告**：程序在收到退出信号（Ctrl+C / SIGTERM / 托盘退出）、正常结束或异常崩溃时，自动将当前 Go 运行时内存指标（Alloc、Sys、Heap、Stack、GC）、各业务模块连接池与缓存（`cloudflare_ech` 路由/IP缓存/H2/H1客户端、`certstore` 动态证书、`connect` 活跃隧道、`netdial` 传输池、`cookie`、`rewrite` 规则）及 pprof 堆内存分布、完整协程栈转储至日志目录（`mem_dump_<timestamp>.txt`、`heap_<timestamp>.pprof`、`goroutines_<timestamp>.txt`），并同步输出至控制台与日志文件；
  - **托盘菜单新增「转储内存诊断 (Dump Memory)」**：用户在运行或视频播放时可随时右键托盘点击转储，无需退出即可即时排查内存占用与定位异常连接；
  - **内存警戒看门狗（WatchDog）**：后台监控当堆内存超过 300MB 警戒线时自动触发快照；
  - **视频流式传输内存防泄漏与即时释放**：修复单块写入超时过长（由 30 分钟优化为 30 秒），并在流式传输循环中监听客户端中断（`Context().Done()`），配合 32KB 缓冲池复用，彻底避免用户跳进度或切片时孤儿流与底层连接堆积造成的内存膨胀。

## v3.5.18

### Fixes & Improvements

- **回滚引导 DoH 变更**:
  - 回滚 `resolveViaBootstrapDoH` 中引入的第三方端点，严格保持 1.1.1.1 / 1.0.0.1 纯净 DoH 链路与原设计标准；
  - 保留更新下载超时放宽（45s / 150s）与 `github.moeyy.xyz` 镜像兜底，确保大文件下载稳定性。

## v3.5.17

### Fixes & Improvements

- **国内引导 DoH 高速解析与更新超时优化**:
  - **阿里云引导 DoH 集成**：在 `resolveViaBootstrapDoH` 中加入国内高可用 DoH 端点（`223.5.5.5` 与 `223.6.6.6`），解决国内网络环境下因直连 `1.1.1.1` 握手丢包或延迟高导致域名解析阻塞的问题，实现 5ms 级秒解；
  - **放宽更新检查超时并扩充镜像源**：将 `FetchBytes` 镜像单源超时调整为 25s，总超时由 25s 放宽至 45s（二进制文件下载放宽至 150s），并扩充 `https://github.moeyy.xyz/` 高速镜像源，彻底根除 25s context deadline exceeded 更新超时；
  - **完善 TLS 握手异常解包**：修复深层包装证书错误的分类短路逻辑，保障单连接探测准确高效。

## v3.5.16

### Fixes & Improvements

- **彻底根治并发连接风暴与 1GB 内存/套接字耗尽（`ERR_NO_BUFFER_SPACE`）**:
  - **单连接优先探测，根除 18 倍连接乘数**：未缓存路由时优先以单连接尝试 `fragment`（真实 SNI 分片），成功后直接缓存并复用，绝不再盲目向源站同时发起 ECH/SNI/Fragment 3 方案 × 2 IP × 3 指纹降级共 18 条并发连接；
  - **客户端取消流时不销毁 H2 连接池**：在用户划走、中止视频预加载或页面导航产生 `context.Canceled` 时，严格保留底层 `http2.Transport` 连接池与路由缓存，杜绝反复销毁与重建传输池造成的内核套接字及非分页内存泄漏；
  - **增强包装证书错误识别**：优化 `IsCertError` 支持深层解包分类，使假 SNI 证书不匹配立即短路跳出，防止冗余 TCP 重连。

## v3.5.15

### Fixes & Improvements

- **彻底修复国内直连 GitHub 检查更新卡死 5 分钟的问题**:
  - **TLS 分片免翻墙绕过 GFW**：在 `netdial.FetchBytes` 中将直连 GitHub（含 `github.com` 及重定向资产源 `objects.githubusercontent.com`）注入 `GitHubRoundTripper`，利用 DoH 解析真实 IP + TLS ClientHello 分片（`FragmentDo`）彻底绕过 GFW 对 GitHub SNI 的黑洞丢包与重置。
  - **Transport 握手超时兜底**：在底层 `TransportWithIPMode` 中显式设置 `TLSHandshakeTimeout: 10s`、`ResponseHeaderTimeout: 30s`，杜绝未设握手超时导致 GFW 丢包时 Go 原生标准库死等 5 分钟（`OpTimeout`）的严重缺陷。
  - **多源智能竞速与独立超时**：并发竞速直连分片与 4 大国内高速镜像源（`gh-proxy.com`、`ghfast.top`、`ghproxy.net`、`ghproxy.cn`），单源超时 15 秒（二进制下载 90 秒），首个成功结果立即返回并取消其他请求，秒级完成版本检测与更新包下载。

## v3.5.6

### Fixes & Improvements

- **彻底修复 `serveMITMConnect` 崩溃（`close of closed channel`）**:
  - 修复 `singleConnListener` 与 `closeNotifyConn` 之间因独立 `sync.Once` 重复关闭 `done` channel 导致的 panic，统一收拢至 listener 的单例关闭逻辑。
- **TLS ClientHello 采用 TCP 记录分节（TCP Segmentation，完美支持 nyaa.si / DDoS-Guard）**:
  - `fragment` 模式由原先拆分出 40+ 个微小 TLS Record 改为基于 TCP 层分节（保持合法单一 ClientHello 记录，配合 `TCP_NODELAY` 拆为多段 TCP 报文发出）。
  - 既能彻底打破 GFW DPI 的单包明文 SNI 匹配，又能完美兼容 DDoS-Guard / WAF，不再回退到泛域名证书导致握手异常。
- **自动检查更新全面支持 302 重定向与 GitHub 镜像加速兜底**:
  - 修复 `FetchBytes` 因 `ErrUseLastResponse` 导致 GitHub Releases `latest/download/checksums.txt`（302 跳转）检查更新直接报错失败的问题。
  - 为 GitHub Releases 与文件下载增加了国内镜像（`gh-proxy.com` / `ghproxy.net`）自动故障转移兜底。

## v3.5.5

### Changes & Features

- **SNI 伪装默认域名轮换（高信誉主流服务白名单，绝不留空）**:
  - 移除了假 SNI 留空的逻辑，配置默认伪装 SNI 轮询列表（`apple.com`、`icloud.com`、`msa.apple.com`、`microsoft.com`、`azure.microsoft.com` 与 `*.windowsupdate.com` 合法子域名）。
  - 在未显式指定自定义 SNI 时，按 Round-Robin 线程安全轮换上述不受干扰的大型主流服务域名，避免单域名流量特征与空 SNI 导致的握手异常。

## v3.5.1

### Changes & Features

- **全面移除广告拦截与广告插入 (Zero Ad Tampering)**:
  - 彻底停用并移除 HTML 广告注入（`ads.js`）与拦截逻辑，代理对所有网页 HTML 内容零修改、零注入。
  - 所有网站流量均通过原生 32KB 分块实时流式传输（Direct Streaming），零内存缓存等待。
- **PAC 规则统一使用单一信源 (pac.txt Only)**:
  - PAC 系统代理规则统一且仅使用 `https://4545810.xyz/pac.txt`，不再维护或依赖其他清单。

## v3.5.0

### Changes & Features

- **全链路直接流式传输 (Full-Pipeline Direct Streaming)**:
  - 移除了由于 AdBlock 需求而导致的响应体全量读入内存缓存机制 (`io.ReadAll`)。
  - 所有无需改写的请求（普通站点如 Pixiv 的 HTML、API JSON、JavaScript、CSS、图片、音视频等），一律直接流式分块实时写出给客户端，首包即达（TTFB 趋近直连），彻底消除内存等待延迟。
- **官方讨论区链接更新 (Feedback URL Update)**:
  - 托盘右键菜单中的反馈链接与文档更新为 `https://chatto.4545810.xyz`。

## v3.4.3

### Fixes & Improvements

- **彻底移除 EasyList 与代理层 204 请求中断 (Complete Removal of EasyList AdBlock)**:
  - 彻底移除 EasyList 清单拉取、规则解析与代理层网络拦截逻辑。
  - 删除代理网关处对目标 URL 的 `204 No Content` 阻断，彻底消除因规则通配导致的 `pixiv.net`、`e-hentai.org` 等正常站点根路径与页面资源被误拦截为空响应的问题。
  - 代理层回归纯净反向代理与隧道转发职责，所有流量 100% 直连上游正常加载。

## v3.4.2

### Fixes & Improvements

- **EasyList 过滤引擎纯净化 (Network-Only Domain+Path Filter)**:
  - 彻底移除 EasyList 对网页 HTML 的破坏性篡改：彻底删除 HTML URL 剥离 (`StripMatchedURLs`)、元素隐藏样式 (`##` Cosmetic `<style id="ech-proxy-easylist-style">` 注入)、`$csp` 响应头篡改与 `$removeparam` 参数过滤。
  - 严格遵循设计原则：**EasyList 仅在网络请求层对 `domain` 与 `domain + path` 进行匹配与 204 拦截**，绝不修改、隐藏或删除网页本身的 DOM 元素及静态资源，确保页面完整正常渲染。

## v3.4.1

### Fixes & Improvements

- **CI/CD 流水线与平台设计边界对齐 (CI Calibration)**:
  - 依照架构设计意图（ECH 核心运行模式专门针对 Windows 系统设计，非 Windows 平台无需常驻代理服务），移除 Linux CI 容器中启动后台代理服务与探测的冗余测试步骤，收敛为严格的 CLI 工具链断言（`version`、`check` 校验上游 JSON、`pac` 生成与 `help` 校验）及全架构交叉编译。
  - 消除 Linux 容器中因冷启动阶段远端 `ads.js` 尚未完成异步拉取而导致的 smoke test 偶发失败，确保发布流水线清洁稳定。

## v3.4.0

### Changes & Features

- **AdScript 注入引擎重构 (Remote-Only Dynamic Injection)**:
  - 彻底移除内置默认脚本 (`BuiltInAdScript`) 与 `on.txt` 远端轮询及状态开关，全面改为远端 `ads.js` 原样直插模式。
  - 仅在拉取到远端有效脚本（或读取本地磁盘缓存 `<dataDir>/ads.js`）时插入代码；初次无脚本或未拉取到时不注入任何内容。
  - 注入锚点严格限定在 HTML 的 `</body>` 标签前（页面无 `</body>` 时追加末尾），确保符合页面 DOM 渲染时序，不再插入 `</head>` 标签前。
- **文档与托盘交互指南 (Tray UI & Quickstart)**:
  - `README.md` 增加 Windows 任务栏系统托盘（System Tray）各项右键菜单功能对照表。
  - 增加新用户初次使用流程指南（6 步新手安装、导入证书与启动配置）。
  - 文档与 CLI 选项严格脱敏，不外露任何内部广告相关参数。
- **预发布加固与跨平台校验 (Hardening & CI)**:
  - 统一全局 DoH 域名单一信源。
  - 修复 Windows `copylocks` 与 HTTP/1.1 MITM 阻塞问题，完善 Windows/Linux/macOS 多架构交叉编译与 smoke test 验证。

## v3.3.1

### Pre-Release Fixes (hardening pass)

- **Data races removed** — `config.ReplaceFrom` writing `UpstreamOrder` while the portal read it unlocked (8443 silent-compat loader) is fixed by a locked `OrderSnapshot()`; `BuildEntryRewriterForHost` no longer rewrites `Compiled`/`CompiledReplace` into the shared `BodyReplace` backing array on every request (compile-once, only when nil). `go test -race` is clean under concurrent requests.
- **CONNECT/MITM TLS state & HEAD/204 body handling** — The `closeNotifyConn` wrapper hides `*tls.Conn` from `http.Server`, leaving `req.TLS == nil`; this stripped `; Secure` from HTTPS `Set-Cookie` headers (breaking `SameSite=None; Secure` sessions). `req.TLS` is now restored from `tlsConn.ConnectionState()` in the handler. `HEAD`, `204` and `304` responses are no longer rewritten or re-injected, and the upstream `Content-Length` is preserved.
- **Windows `go vet` & clipboard** — `copyToClipboardOnPlatform` no longer converts `uintptr` to `unsafe.Pointer` (uses `kernel32!RtlMoveMemory`) and frees `hMem` with `GlobalFree` on failure. CI now runs `go vet` for `windows/amd64` and `windows/386` (previously Linux only) and verifies all 12 Flutter FFI exports (`ECHInit`, `GetProxyPort`, `IsEchReady` were previously unchecked).
- **Docs & observability** — CLI help and `README.md` now describe the IPv4 (`-4`) default (previously a dual-stack default).

## v3.3.0

### Changes & Features

- **Unified PAC Proxy Architecture (`127.0.0.1:8443`) & Strict `.443.exe` Isolation** —
  - By default (`ech-proxy.exe`), the proxy runs strictly as a unified HTTP/HTTPS PAC proxy on `127.0.0.1:8443`, automatically configuring the Windows system PAC (`http://127.0.0.1:8443/proxy.pac?t=<ts>`) without opening `l.moonchan.xyz:8443` on startup (`l.moonchan.xyz` portal remains independently accessible via `ech-proxy.8443.exe portal` or the tray menu).
  - When the executable filename does **not** end with `.443.exe` (and `-local` is not explicitly passed), port 443 is never bound and the local 443 transparent proxy code path is strictly not executed.
- **Seamless HTTP & HTTPS Proxy Handling + 3 GFW-Bypass Transports** —
  - **HTTPS (`CONNECT host:443`)**: Local CA (`CertStore`) dynamically signs leaf certificates with full chain, decrypts HTTP/1.1 & HTTP/2, and routes upstream via **(1) DoH + SNI Camouflage**, **(2) DoH + Cloudflare ECH**, or **(3) DoH + TLS ClientHello Fragment** (`DialFragmentedTLS`), with strict upstream certificate verification (`truedomain.com` hostname, expiration, and trust chain) and one-time token force-access (`?__ech_proxy_force_cert__=<token>`).
  - **Plain HTTP (`http://`) & WebSocket**: Automatically strips `Proxy-*` hop-by-hop headers, upgrades standard port-80 requests to HTTPS via the 3 GFW-bypass modes when supported, and seamlessly falls back to DoH-resolved plain HTTP (`PlainHTTPDo`, preserving request bodies) for HTTP-only origins or custom HTTP ports. Also supports plaintext HTTP inside `CONNECT` tunnels via first-byte sniffing.
- **IPv4 Default (`-4`) with Dual-Stack (`-dual`) / IPv6 (`-6`) & Built-in DoH Failover** —
  - Defaults to IPv4-only (`-4` / `v4`), with `-dual` (dual-stack IPv4 + IPv6) and `-6` (IPv6 only) flags and runtime tray switching.
  - Built-in DoH endpoints: primary `https://4545810.xyz/doh` and secondary `https://1.1.1.1/dns-query` with automatic failover.
- **Decoupled Remote PAC Whitelist (`pac.txt`)** —
  - Default PAC whitelist fetched from `https://4545810.xyz/pac.txt` (line-delimited domains, fallback to `[]` on failure; `-all` routes all domains through the proxy).
- **One-Click CA Uninstall & GitHub Releases Auto-Updater (`win/updater.go`)** —
  - Added `ech-proxy ca uninstall` (`-ca-uninstall`) and tray menu item to remove the local CA from Windows User Root store (`certutil -user -delstore Root`) and macOS keychain.
  - Added automatic update checking and background downloading from `https://github.com/Hana-ame/ech-proxy/releases` with SHA-256 verification against `checksums.txt`, staging `.update.new` and applying atomic self-replacement on exit/restart (`ech-proxy update`, tray menu, or `--no-auto-update`).
- **Fix: `SysProxyManager.AllMode()` getter & Gin proxied-host route isolation** —
  - Added `SysProxyManager.AllMode()` in `win/sysproxy.go` for cross-platform compilation with `win/tray.go`.
  - Added top-level Gin middleware in `echproxy/portal.go` so non-portal/non-loopback proxied requests across all HTTP methods (`POST /`, `HEAD /`, etc.) route directly to `proxyHandler`.

---

## v3.2.0

### Changes & Features

- **System Tray, Windows Auto-PAC, Local Rotating Logger & Multi-Arch Release Matrix** —
  - Pure-Go Win32 system tray (`win/tray_windows.go`) with console show/hide toggle, PAC / Global / Direct mode switching, CA install, and log folder quick-open.
  - Rotating file logger (`echproxy/logger`) with panic recovery and `crash-latest.log` dump.
  - Expanded cross-compile matrix covering `386`, `amd64`, and `arm64` for Windows, Linux, macOS, and Android APKs.

---

## v3.1.1

### Changes & Features

- **Fix: goreleaser.yml / release.yml release-asset collision on plain tags** — On `v3.1.0` the `goreleaser` workflow failed (`422 already_exists`) because both `release.yml` and `goreleaser.yml` triggered on the same `v*` tag push and both uploaded same-named desktop binaries (`ech-proxy-{linux,windows}-{amd64,386}`) + `checksums.txt` to the same GitHub release. `release.yml`'s upload was non-fatal (warn-and-keep), `goreleaser`'s was fatal → flaky by timing (v3.0.0 happened to not interleave, v3.1.0 did).
  - Fix: removed the desktop `build` matrix job from `release.yml` (it built `ech-proxy-{linux,windows}-{amd64,aarch64,386}`, all of which `goreleaser.yml` already builds as a superset — goreleaser also adds `darwin` + `ech-proxy.443.exe`). `release.yml` now owns **only the Android APKs + the release notes body**, restoring the documented design (see the `goreleaser.yml` header comment: "release.yml builds the Android APKs, GoReleaser builds the desktop binaries plus checksums. Their asset names do not collide."). No published artifact is lost; the arm64 naming becomes consistent (`arm64` across all platforms, previously `release.yml` used `aarch64` only for linux).
  - Net effect: plain `v*` tags now publish cleanly through both workflows with no asset-name overlap.

### Notes

- No Go source changes this release; behavior identical to v3.1.0. `go test ./... -race` remains 11/11 green (verified locally; Go CI run `39571344307` on `merge/ech-proxy-20261021` was green).

## v3.1.0

### Changes & Features

- **ECH & Direct paths now share the same upstream-cert validation + warning pages as the SNI path** — Previously only the SNI-camouflage path validated the upstream cert; ECH (`ech/client.go:newTransport`) and Direct (`netdial` via new `directDo`) cert failures surfaced as a bare `502 upstream: ...`. Now all three paths run `validateUpstreamCert` after the TLS handshake, so any cert failure renders the distinct HTML warning page:
  - ECH path: switched to `InsecureSkipVerify` + manual check (ECH disguise — outer SNI = shell, inner encrypted real SNI — is untouched); the Cloudflare-served cert for the real host passes hostname + chain.
  - Direct path: new `directDo` (`ech/sni.go`) uses `netdial.TransportWithIPModeAndCertCheck`, a dedicated transport that does `InsecureSkipVerify` + manual check (the shared `netdial.Transport` used by DoH/fetches is untouched).
  - `RoundTrip`'s fallback chain propagates cert errors from the direct fallback too.
- **Certificate chain / trust-root verification (third category)** — `validateUpstreamCert` now also runs `leaf.Verify({Roots: netdial.RootPool(), Intermediates: <peer chain>})` (after time + `VerifyHostname`). A self-signed / unknown-CA / missing-intermediate cert yields `ErrCertUntrusted` → a third, distinct warning page: 「上游证书链未被系统根信任」. Order: time → hostname → chain.
- **「强行访问」session-level memory + one-time token + rate-limiting (anti silent-bypass)** — Replaces the trivial `?__ech_proxy_force_cert__=1` bypass, which any page could embed to silently skip cert checks:
  - Each warning page issues a one-time random token (16 bytes, hex) bound to the upstream host, embedded only in ech-proxy's own warning-page HTML (cross-origin scripts can't read it). Force-access now requires `?__ech_proxy_force_cert__=<token>` matching (constant-time compare); the bare `=1` no longer bypasses.
  - Consuming a valid token marks that host **approved for the session** (in-memory `approved` set), so subsequent subresource requests to it load without re-warning (usable UX) — and without needing the token.
  - Rate-limit: max 6 tokens/min per host (sliding window); over-limit returns no button (shows a 「稍后刷新重试」 note). Approved-set capped at 256 hosts (session-level eviction).
  - Net effect: an attacker-embedded `?__ech_proxy_force_cert__=1` link on a non-approved host is ignored → the request still runs the cert check → renders a warning, never silently bypassing.

### Tests

- `ech/certcheck_test.go` rewritten with a test CA: covers expired / not-yet-valid / mismatch / untrusted-chain / trusted-chain-pass / wildcard / force-bypass / no-cert / time-first / classify-non-cert-error (chain pass/fail are hermetic via `SetRootPoolOverride`).
- `proxy_test.go:TestCertWarningPage`: distinct expired/mismatch/**chain** pages; one-time-token force flow (extract token → consume → approved → session memory loads subresources); anti-embed (a second host carrying `=1` is NOT bypassed → warning).
- Verified: `go vet ./...` OK, `go build ./...` OK, `go test ./... -race` (CI's exact command) 11/11 PASS.

### Notes

- The MITM client-facing cert override (`certstore`) is unchanged. Disguise (fake SNI + `InsecureSkipVerify`) preserved on all paths — verification is always against the real domain, never the disguised SNI.
- Force-access approval is session-level (process memory, not persisted); a host approved once stays approved until process restart. If you want stricter per-request re-approval, that's a follow-up.

## v3.0.0

### Changes & Features

- **Upstream certificate validation in the SNI-camouflage path (MITM cert-override gap)** — Because ech-proxy in MITM mode presents its own locally-trusted CA leaf to the client, the client can no longer see or judge the *real* upstream certificate. The proxy now validates the upstream cert itself on the SNI-front dial (`ech/sni.go:dialUTLS`), **right after the TLS handshake**, without touching the disguise:
  - Reads the peer certificate the server returns, then checks **(1) time validity** (`NotBefore`/`NotAfter`) and **(2) hostname coverage of the *real* requested domain** (`leaf.VerifyHostname(realDomain)`).
  - The fake SNI (`cloudflare-ech.com` by default) and `InsecureSkipVerify` are **kept intact** — verification is against the real domain, never against the disguised SNI (the sent fake domain and the returned cert's domain are necessarily different, so SNI-matching is semantically wrong here). Disguise is not sacrificed.
  - Two **distinctly-worded** HTML warning pages (HTTP 502 + `text/html`):
    - **Expired / not yet valid** → 「上游证书已过期或尚未生效」(amber).
    - **Hostname mismatch** (cert not valid for the requested domain — possible MITM or wrong server) → 「上游证书与请求域名不一致」(red).
  - **「强行访问」(Force Access) button** on each warning page. Clicking re-requests the same URL with `?__ech_proxy_force_cert__=1`; the proxy injects a `WithAllowBadCert` context flag (stripping the param before it reaches upstream), so the cert check is skipped and the upstream is served — an explicit user opt-in, like a browser's "proceed anyway".
  - `RoundTrip`'s auto fallback chain (ECH ↔ SNI ↔ direct) now **propagates cert errors immediately** instead of masking them behind a fallback attempt, so the warning page always surfaces.
- **Tests** — `ech/certcheck_test.go` covers expired / not-yet-valid / mismatch / valid / wildcard / force-bypass / no-cert / time-first-precedence / classify-non-cert-error. `proxy_test.go:TestCertWarningPage` asserts the distinct expired vs mismatch pages render with the force-access button and that `?__ech_proxy_force_cert__=1` bypasses the check end-to-end.

### Notes

- Only the SNI-camouflage path performs this manual check this release (it is the one that previously used `InsecureSkipVerify:true`). The ECH (`ech/client.go:newTransport`) and plain-Direct (`netdial`) paths already verify normally and were left unchanged. Chain/trust-root verification is not added (only hostname + time, per the two failure categories); self-signed-but-correct-hostname is a known gap to be addressed in a follow-up if needed.

## v2.2.0

### Changes & Features

- **32-bit x86 (386) desktop builds** — Every release now also ships `ech-proxy-windows-386.exe` and `ech-proxy-linux-386` for 32-bit computers (e.g. legacy 32-bit Windows PCs). Previously only amd64/arm64 binaries were published, and an amd64 PE executable cannot start on a 32-bit OS at all — the binary simply refused to open. On a 32-bit Windows machine, download **`ech-proxy-windows-386.exe`** (rename it to `ech-proxy.443.exe` if you want the port-443 local transparent proxy mode to auto-start, same rule as the Linux/macOS rename note).

---

## v1.2.1

### Changes & Features

- **Full CORS headers across all proxy and service responses** — All responses served by the proxy (including media streaming, index portal, service worker fallback, API routes, and error pages) now include comprehensive CORS headers (`Access-Control-Allow-Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, `Access-Control-Expose-Headers`, `Access-Control-Max-Age`, `Access-Control-Allow-Private-Network`, `Cross-Origin-Resource-Policy: cross-origin`, and `Timing-Allow-Origin: *`).
- **Strict CORS override over upstream & original headers** — Upstream responses with restrictive CORS headers (such as `Access-Control-Allow-Origin: https://twitter.com`, `Cross-Origin-Resource-Policy: same-origin`, or restrictive `Timing-Allow-Origin`) are now stripped and overridden by the proxy's full CORS policy, allowing any website to embed, stream, or inspect media assets (e.g. `video-cf.twimg.com` and `pbs.twimg.com`).
- **Support for HTTP 200 & 206 Partial Content Range streaming** — Exposes `Content-Range`, `Content-Length`, and `Accept-Ranges` via `Access-Control-Expose-Headers`, allowing web video players and clients to seek and stream large media without CORS or Range header restrictions.
- **Unit & Integration tests for Twitter/twimg media proxying** — Verified media proxying to `twimg.l.moonchan.xyz` (`video-cf.twimg.com`) with arbitrary or no client referer (guaranteeing upstream referer override to `https://x.com` to prevent 403 Forbidden anti-hotlink blocks), 200 / 206 response status, true image loading, and full CORS headers.

---

## v1.1.4

### Fixes & Improvements

- **Zero-loss Raw URI transparent forwarding** — Requests to upstream servers now directly preserve the raw `RequestURI` from the client's HTTP request line. Fixes an issue where URL-encoded slashes (`%2F`) inside tag search paths (e.g. `/api/search/%20%24tag%3A%E4%BA%B2%E7%83%AD%2F%E7%94%9C%E8%9C%9C%24`) were prematurely unescaped by Go's URL re-encoder into literal slashes (`/`), causing upstream Express routing to fail with 404 `Cannot GET /api/search/...`.
- **Android cold-start crash fix (ANR watchdog elimination)** — `StartProxy` and bootstrap IP resolution are now executed asynchronously on a background worker thread instead of blocking the Android UI thread. Eliminates the startup timeout kill / ANR crash that caused the app to crash twice before opening on the third attempt.
- **Android verbose logging enabled by default** — Enabled `echproxy.Debug = true` in the Android native entrypoint, so all per-request routing logs and upstream response statuses are streamed in real-time to the fullscreen log UI.
- **Android `IP_MODE` environment variable support** — Pinned upstream egress family support (`IP_MODE`) is now wired into the Android build, bringing it to feature parity with the desktop flags.
- **Android background freeze & kill prevention (Foreground Service + WakeLock)** — Transitioned the Android proxy runtime into an Android Foreground Service (`ProxyService`) with persistent status notification, preventing Android 11+ Linux cgroup freezer (Cached Apps Freezer) and LMKD from suspending/killing the proxy process when switching to a browser. Acquired a partial WakeLock to sustain network operations during screen-off/standby, and added automatic battery optimization exemption prompt (`REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`) to bypass OEM aggressive power killers.
- **Android UI & control enhancement** — Added top control bar with "Start/Stop Proxy" toggle, "Open Browser" direct launch button, and live status indicator ("Running on port 8443 (Foreground Service active)") above the real-time log terminal.
- **Android JNI string safety & panic protection** — Added panic recovery around all Go exported C entrypoints, and converted non-BMP UTF-8 characters to CESU-8 surrogate pairs in `GetLogs()` to prevent Dalvik/ART `NewStringUTF` aborts.
- **Upstream 302 redirect interception & Location rewriting** — Disabled Go's default internal redirect-following policy (`http.ErrUseLastResponse`) across ECH and Direct clients. 301/302 responses are now preserved and returned to the browser with fully rewritten `Location` domains and ports, fixing auth subdomain handoffs (e.g. Pixiv `/login.php` -> `pixiv-accounts.l.moonchan.xyz:8443/login`) and preventing broken relative calls like `/ajax/login`.
- **Declarative per-upstream `ip_mode` (`upstream.json`)** — Upstreams and wildcards can now specify `"ip_mode": "v4"`, `"v6"`, or `"auto"`. The ECH client isolates connection pools per IP mode to prevent connection sharing between families. Pixiv services are pinned to `v4` in `upstream.json`, resolving the IPv6 403 block on Android out of the box.
- **Declarative `cookie_priority` strategy (`upstream.json`)** — Added declarative cookie precedence configuration (`"seed"` vs `"browser"`) to upstream configs and wildcard rules. In `"seed"` mode (configured for Pixiv), server-side authenticated sessions (`PHPSESSID`, `device_token`, etc.) are protected from being clobbered by stale/guest client browser cookies, while client preference tokens are seamlessly merged.
- **Control plane cookie switcher & trigger** — The upstream portal page (`https://l.moonchan.xyz:8443/`) now provides interactive control buttons (`[ 🍪 使用公用 Cookie ]` / `[ 👤 使用本地 Cookie ]`) and live status pills for configured upstreams. Users can switch between public delegated login and private browser autonomy in one click. Also supports URL trigger (`?_cookie_mode=seed|browser`) with automatic clean-URL 302 redirects, and dedicated control API endpoints (`/control/cookie` and `/_ech/cookie`).
- **Fixed cookie auto-injection & browser cookie seeding** — `parseCookieString` now parses both standard semicolon format and Netscape HTTP Cookie File format (curl/cookies.txt). Configured upstream cookies are not only merged into all outgoing upstream requests, but also automatically seeded via `Set-Cookie` (`Domain=l.moonchan.xyz`) on initial browser responses, allowing client-side JavaScript (`document.cookie`) and sibling subdomains to stay permanently authenticated without manual login. Pixiv session cookies are now pre-configured in `upstream.json`.
- **Dual Android release flavors: Standard vs Lite (Zero-Permissions)** — Added Gradle flavor separation to produce two distinct Android APKs in every release:
  - **Standard (`ech-proxy-android-<version>.apk`)**: Background-safe edition with Foreground Service, WakeLock, and battery optimization whitelist prompt to prevent Android 11+ Cached Apps Freezer and LMK kills.
  - **Lite (`ech-proxy-android-lite-<version>.apk`)**: Permissionless edition with zero runtime permissions (no notification permission, no battery optimization dialog, no ongoing notification). Runs the proxy directly on a background thread.
- **Anti-hotlinking Referer override restoration & wildcard propagation** — Restored unconditional explicit `Referer` override in `buildUpstreamRequest` and synchronized `w.Referer` into wildcard headers maps, preventing client request referers from passing through and triggering upstream 403 Forbidden errors on anti-hotlinked CDNs (e.g. `video-cf.twimg.com` and `twimg-*.l.moonchan.xyz`).

---

## v1.1.3

### Fixes & Improvements

- **`-ip-mode` and `-local-ip` CLI flags** — The upstream egress IP family and DoH bootstrap IP were previously reachable only through the undocumented `IP_MODE` / `LOCALIP` environment variables. Both are now desktop flags (`win/main.go`); the env vars survive as their defaults, so a flag always wins when both are set. Android has no CLI and keeps reading the env vars.
- **Pixiv 403 root cause and fix** — An instance egressing over IPv6 received a static 403 "Access blocked" from `www.pixiv.net` while the same build over IPv4 received 200. `www.pixiv.net` publishes no AAAA record, but the ECH shell domain `cloudflare-ech.com` does, so in `auto` mode the TCP leg follows whatever family the OS resolves. Fix: `-ip-mode v4`.
- **Egress family is now observable** — In `auto` mode the first upstream dial logs `Upstream egress: IPv4 via <addr> (IP_MODE unset, family chosen by the OS)`, and the startup banner reports `IP Mode: auto | v4 (pinned)`. Previously the chosen family was invisible, which is what made the above take hours to diagnose.
- **`CheckDualStack` misnaming corrected** — Its doc said "detects local IPv4/IPv6 connectivity" but it only inspects `moonchan.xyz`'s A/AAAA records, so it returned the same result on every machine (always `IPv6=false` today). Doc comment fixed and the log line renamed from `IP stack check: IPv4= IPv6=` to `Upstream DNS records (moonchan.xyz): A= AAAA=` so it cannot be misread as a local-stack probe again.

---

## v1.1.2

### Fixes & Improvements

- **Cross-subdomain cookie sharing** — Server-side CookieJar now associates domain cookies (e.g. `.pixiv.net`) with parent domain keys, automatically sharing session cookies (`PHPSESSID`) between SSO/auth endpoints (`accounts.pixiv.net`) and portal/subdomain services (`www.pixiv.net`, `comic.pixiv.net`, etc.).
- **Browser-side `cookie_domain` rewriting** — Added declarative `cookie_domain` support to `UpstreamConfig` and `WildcardRule`. Upstream Set-Cookie headers can now be rewritten to a shared parent domain (such as `l.moonchan.xyz`), preserving login sessions across sibling subdomains in the browser.
- **Android dynamic versioning** — Android builds now dynamically track release git tags for `versionName` and `versionCode`, display version in UI startup logs, and produce versioned APK packages (`ech-proxy-android-<version>.apk`).
- **Local config file support** — `LoadConfig` and `FetchBytes` now support local file paths and `file://` URIs, enabling seamless local testing via `-config`.

---

## v1.1.1

### Changes & Features

- **Pixiv upstream configuration** — Added upstream rules for `pixiv.l.moonchan.xyz` (wildcard `*.pixiv.net`), `pximg.l.moonchan.xyz` (i.pximg.net image CDN), and `pximg-s.l.moonchan.xyz` (s.pximg.net static assets).
- **Custom upstream config CLI flag** — Added `-config` flag to desktop binary for specifying local or custom `upstream.json` URLs for testing and debugging.

---

## v1.1.0

### Fixes & Improvements

- **ECH TLS fingerprint** — ECH mode now uses `utls` with `HelloChrome_120` instead of Go's stdlib `crypto/tls`. Cloudflare JA3/JA4 detection now sees a real Chrome fingerprint, matching SNI mode behaviour.
- **SNI transport memory leak** — `sniTransports` cache is now bounded (max 256 entries, 30-min TTL) with a background reaper goroutine. Previously it grew unbounded.
- **Response re-compression** — After rewriting a gzip-encoded response body, the proxy now re-compresses with gzip if the client's `Accept-Encoding` supports it, restoring wire efficiency.
- **Error logging** — Body read errors and decompression failures now emit `log.Printf` instead of silently writing partial data.
- **Magic string constants** — `defaultPort`, `defaultListenAddr`, `dohHost`, `indexHost` are now named constants; no more scattered hardcoded strings.
- **Android JNI memory leak** — `GetLogs()` returns `*C.char` allocated via `C.CString`; a companion `FreeCString()` export is now provided so callers can free it. Adds `#include <stdlib.h>` preamble.
- **`--no-browser` flag** — Desktop binary no longer force-opens a browser in headless/server environments when this flag is set.
- **`ProxyHandler` refactored** — Split the 190-line closure into three named pipeline helpers: `buildUpstreamRequest`, `handleSWFallback`, `rewriteAndSendBody`.

---

### ech-proxy (Windows / Linux Desktop)

ECH (Encrypted Client Hello) domain fronting reverse proxy with multi-upstream routing:

- TLS mode listens on 127.0.0.1:8443 by default; automatically opens the browser to the entry index at https://l.moonchan.xyz:8443 upon startup
- Startup banner displays entry domains with listening ports, matching the exact browser URLs
- Entry examples: twimg.l.moonchan.xyz:8443 (Twitter CDN), asmr.l.moonchan.xyz:8443 (ASMR Online), iwara.l.moonchan.xyz:8443 (Iwara), dlsite.l.moonchan.xyz:8443 (DLsite), etc. Full list in startup banner and portal index
- Wildcard subdomain entries: iwara-* / dlsite-* / asmr-* map to corresponding upstream subdomains
- `--http` enables local HTTP proxy mode (no TLS), `-addr` customizes listening address, `-v` enables verbose per-request logging
