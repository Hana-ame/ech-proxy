# Changelog — 2026-11-30: 新增 `-proxy-server` 额外出口（api-pack `proxy_host` 兼容）

> **变更日期**：2026-11-30
>
> **关联需求**：再加一个出口，必须在 console 用 flag 开启（`flag = proxy-server`），效果与 api-pack 的 `proxy_host` 那个功能一致；全部通过 fragment/sni/ech 这一套转发；`proxy-server=127.0.0.1:8080` 这样，设置了就开、没设置就不开；listen addr 就是设置的这个。

## 〇、 对照 api-pack 参考实现做的改进（v3.9.1）

拿到一份同功能的参考实现（`paramproxy.go`，与 api-pack 逐行对照移植）后，对本出口做了一轮改进。两者是**同一功能的平行实现**，本次取长补短而非替换——保留了本实现更优的部分（CONNECT 隧道、443 拒绝、443 方案下不启动、更完整的源站安全头剥离、真实二进制冒烟取证）。

### Fixes

- **修复回退重试丢 POST body 的真 bug**：原实现对 fallback 重试**复用同一个 `upReq`**，而其 body 在第一次 `roundTrip` 后已被消费完，导致 POST/PUT 直连失败回退到 `-fallback` 时**发出空 body**。现改为缓冲 ≤ `maxBufferedReqBody` 的请求体（`bodyReplay`），回退时 `upReq.Clone` + `attachReplayBody` 原样重放。新增 `TestProxyServerHandlerPostBodyReplayedOnFallback` 锁死（直连失败 → fallback 收到的 body 必须等于原始 `hello-body`）。

### Features

- **CORS 跨源读取**：让任意网页能把本出口当图片/资源反代用（api-pack 的核心使用形态）。回显 `Origin` + `OPTIONS` 预检 `204`。**安全取舍**：绝不回写 `Access-Control-Allow-Credentials`——回写会构成「任意网页带凭据读取 loopback 反代响应」这一已知漏洞（与 `/statusz` CORS 收敛同一教训，参考实现恰好踩了这个坑）。新增 `TestProxyServerHandlerCORSPreflight` 断言 `Allow-Credentials` 必须为空。
- **无目标时的友好降级**（对齐 api-pack）：`/` 返回内嵌的「Proxy URL Generator」生成器页（`assets/proxy-server.html`，`go:embed`）；`/favicon.ico` 重定向门户图标；其余路径重定向回 `moonchan.xyz`。新增 `TestProxyServerHandlerMissingHostShowsGenerator`。
- **bypass.txt 命中优先直交 `-fallback`**：`ProxyServerOptions` 新增 `AdScript`，命中 bypass 的域名优先走上游兜底代理（与 PAC 主线同一判定），未配置 `-fallback` 时退回正常 fragment/sni/ech。`win/main.go` 传入 `srv.AdScript`。
- **未指定 `Origin`/`Referer` 时显式删除**：不再把客户端的跨源 `Origin` 原样透传给上游（对齐 api-pack）。
- **更完整的伪造头剥离**：补齐 `Forwarded` / `CF-Connecting-IP` / `True-Client-IP` / `X-Client-IP` / `Via` / `X-Forwarded-Port`（原先只剥 4 个 `X-Forwarded-*` / `X-Real-Ip`）。

## 一、 新增 `-proxy-server` 额外出口

`ech-proxy` 原有两个出口形态：**PAC 方案**（本地 CA MITM + CONNECT，需装 CA + 改系统代理）与 **443 / 8443 反代**（按 Host 转发，需 hosts 或真实证书）。本版新增**第三个出口**：一个独立的明文 HTTP 监听端口，实现与 [api-pack](https://github.com/Hana-ame/api-pack) `proxy_host` **完全兼容**的反代契约，**客户端既不用装 CA、也不用改系统代理**，把请求打到该端口即可。

### 用法

```bash
# 设置即开启，值就是独立监听地址；不传则该出口完全不存在（默认关闭）
ech-proxy.exe -proxy-server 127.0.0.1:8080
```

客户端三种等价的指定目标方式（与 api-pack 一致）：

```bash
# 1) query 参数
curl "http://127.0.0.1:8080/?proxy_host=example.com&proxy_scheme=https"

# 2) 请求头
curl "http://127.0.0.1:8080/some/path" -H "X-Host: example.com"

# 3) params（base64 的 JSON {"host","scheme","referer","origin","query"}）
curl "http://127.0.0.1:8080/v1/data?params=<base64url-json>"
```

可选覆盖头：`proxy_referer` / `X-Referer`、`proxy_cookie` / `X-Cookie`、`proxy_origin` / `X-Origin`、`proxy_scheme` / `X-Scheme`。

### 关键设计

- **上游统一经 fragment/sni/ech 转发**：本出口复用与 PAC / 443 / 8443 三方案同一条 `cloudflare_ech.RoundTrip`（`echproxy/ech/sni.go` 的 `RoundTrip`，经 `echproxy/proxy.go` 的 `roundTripFn`），不另写传输层——ECH 域前置、SNI 伪装、TCP 报文级分片、DoH 引导、uTLS 指纹全部一致生效。
- **兜底逃逸一致**：在 `SetFallbackProxy` 之后启动，直连分片被封时同样无感回落到 `-fallback` 配置的上游代理（与 PAC 主线同一开关、同一规则）。
- **默认关闭、零侵入**：`-proxy-server` 不传即为空，`ServeProxyServer` 直接返回不监听，主监听端口与既有三方案行为完全不变；设置了就开、没设置就不开。
- **独立监听地址即 flag 值**：listen addr 就是 `-proxy-server` 的值，与主端口（默认 8443）互不干扰，两个出口可同时运行。
- **头处理**：`rewrite.CopyRawHeaders` 透传 + 剥 hop-by-hop（`Connection`/`Keep-Alive`/`Proxy-*`/`Te`/`Trailer`/`Transfer-Encoding`/`Upgrade`）+ 剥客户端可伪造的 `X-Forwarded-*` / `X-Real-Ip`。
- **3xx 留在代理内**：上游重定向的 `Location` 重写为仍经本出口访问（重建 `proxy_host` / `proxy_scheme` 等），避免裸重定向跳出代理，行为对齐 api-pack。
- **SSRF 边界**：HTTP 路径只接受域名目标，IP / 裸主机名一律 `403`；CONNECT 复用 `checkConnectTarget` 的私有 / 保留地址判定；`-proxy-server` 禁止监听 443（443 是 `.*.443.exe` 专用端口）；443 方案下该出口一律不启动。
- **响应头**：剥 hop-by-hop 与源站专属安全头（HSTS / CSP / X-Frame-Options 等），带 `X-Proxy-Status: success`。

## 二、 实现清单

- **新增 `echproxy/proxyserver.go`**：`ProxyServerOptions` / `newProxyServerHandler`（api-pack `proxy_host` 兼容 handler）/ `rewriteProxyLocation`（3xx 重写）/ `ServeProxyServer`（独立监听 + 生命周期）/ `handleProxyServerConnect`（可选 CONNECT 隧道，上游仍走 DoH+uTLS 分片）。
- **`win/main.go`**：新增 `ProxyServerAddr` 字段与 `-proxy-server` flag（env `ECH_PROXY_PROXY_SERVER`）；443 端口校验；`run()` 中在 `SetFallbackProxy` 之后启动该出口并在退出时 `Shutdown`；更新 `FlagOverviewText` 帮助文本。
- **新增 `echproxy/proxyserver_test.go`**：7 个用例离线验证（不打真实网络，stub `roundTripFn`）。

## 三、 验证

- **本地**：`go build ./...`、`go vet ./...` 通过；改动文件 `gofmt` clean。
- **新增单测全绿**：`go test ./echproxy/ -run 'TestProxyServer|TestServeProxyServer'` → 7/7 PASS，覆盖：`proxy_host` 转发与上游 URL / Host 拼装、缺目标 400、IP 目标 403、`X-Host` + `X-Referer`/`X-Cookie`/`X-Scheme` 覆盖、`params` base64 JSON（含 `query` 原样拼回）、3xx `Location` 重写、`ServeProxyServer` 空 addr 不监听 / 443 拒绝。
- **真实二进制冒烟**（`-proxy-server 127.0.0.1:18080`）：
  - 启动日志打出 `[proxy-server] api-pack proxy_host compatible exit listening on 127.0.0.1:18080 (all upstream via fragment/sni/ech)`；
  - 经出口真实请求 `X-Host: www.baidu.com` → `http_code=200`；`?proxy_host=www.baidu.com` → `http_code=200`；
  - **不传 flag 默认关闭**：port 18080 `curl exit=7`（connection refused），日志中 `proxy-server` 行数 = 0。
- **既有失败与本版无关**：`TestNyaaFragmentDo` 在墙内本地网络下因 `nyaa.si` 整 IP TLS 全 RST 而失败（`connection reset by peer`），该测试在未改动 checkout 上同样失败，且 `ech` 包与 fragment 逻辑本版一行未碰；CI 上通过。
