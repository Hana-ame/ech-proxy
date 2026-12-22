# 安全模型与信任边界

本文档说明 ech-proxy 的信任假设、攻击面与已实施的安全边界。代码变更涉及以下边界时请同步更新本文件与对应测试。

## 1. 它在本机做了什么

- 安装/使用本地自签 CA（`<dataDir>/ca/ca.pem` + `ca.key`），在 PAC 方案与 443 方案下对 HTTPS 做本地 TLS 终结（MITM），再通过 DoH + fragment / SNI / ECH 上游通道访问源站。
- 可选修改 Windows 系统代理（PAC 或全局），退出时恢复原状态。
- 可选从远端拉取 `upstream.json`、`pac.txt`、`bypass.txt`、`adult.txt`、`block.json`、`ads.js` 与 8443 门户证书/私钥。

**含义**：信任 ech-proxy 等价于信任其二进制、其远端配置/脚本来源，以及本机 `ca.key` 的保管。不要在不信任的网络环境里把 8443 门户直接暴露到公网。

## 2. 管理/诊断端点访问控制（`echproxy/portal.go`）

以下端点属于管理/诊断接口，统一由 `adminRequestAllowed` 判定：

| 端点 | 访问规则 |
| --- | --- |
| `/statusz` | 回环客户端始终允许；非回环客户端必须通过 `-token`（`Authorization: Bearer`）或 `-user/-pass`（Basic）认证，否则 404 |
| `/debug/log`（含 `?download=1`、`?crash=1`） | 同上；未认证的远程请求返回 404，不泄露日志或端点存在性 |
| `/__ech_proxy__/ads.js?refresh=1` | 仅回环或已认证客户端可触发强制刷新；脚本本体的 GET 仍是公开的 |
| `/healthz`、`/proxy.pac`、`/hosts.txt`、`/ca.pem`、`/ca.crt`、`/` | 公开（PAC/CA/hosts 本来就是给客户端下载的） |

- 不信任 `X-Forwarded-For`（`SetTrustedProxies(nil)`），伪造该头无法绕过限速或管理端点。
- **同机反代提醒**：若 8443 门户前挂了同机反向代理/隧道（如 `cloudflared`），所有请求的 `RemoteAddr` 都会是回环地址，管理端点会被视为本机访问；请在该反代层额外限制 `/statusz`、`/debug/log` 等路径。
- 认证失败限速：单 IP 5 分钟内 10 次失败后拒绝（`AuthConfig.Check`）。

## 3. `-proxy-server` 额外出口

- 监听回环地址（`127.0.0.1` / `localhost` / `[::1]`）时可无认证运行（本机使用）。
- **监听非回环地址（如 `0.0.0.0:8080`、`:8080`）时必须配置 `-token` 或 `-user/-pass`，否则 `ServeProxyServer` 直接拒绝启动**，避免把带回显任意 Origin CORS 的代理开放给同网段/公网。
- 该出口 HTTP 路径只接受域名目标（拒绝 IP / 裸主机名），CONNECT 禁止私有/保留地址，绝不回写 `Access-Control-Allow-Credentials`。

## 4. 远端证书与私钥来源（8443 门户方案）

- `cert_path` / `key_path` 仅允许 `https://`、`file://` 或本地路径；**明文 `http://` 与其它 scheme 一律拒绝**（`certstore.validateCertSource`）。
- 远端拉取失败时回退 `certs/l.moonchan.xyz/` 本地文件。该目录为仓库有意保留（见 `AGENTS.md`）。
- 远端证书/私钥仍由配置来源决定信任：`upstream.json` 本身若来自远端，其完整性依赖 HTTPS 与来源站点可信；建议生产部署固定使用可信地址或本地配置。

## 5. 远端脚本与规则

- `ads.js`、`adult.txt`、`block.json`、`pac.txt`、`bypass.txt` 默认从 `https://4545810.xyz/` 拉取并缓存到 `<dataDir>/cache/`；`ads.js` 会被注入被代理的成人站点页面，拥有该页面上下文的脚本执行权限。若不能信任该来源，请使用 `-skip-ad-script` / `-skip-ad-block` 或自建镜像 URL。
- 本地 `pac.txt` / `bypass.txt` 优先于在线来源，且本地文件不写入在线缓存。

## 6. 更新校验

- 更新包先按 Release `checksums.txt` 做 SHA-256 校验，并按构建时间拒绝降级覆盖。
- 已预留可选 Ed25519 签名校验（`checksums.txt.sig`，`win/updater_sig.go`）。当前默认公钥 `ReleasePublicKeyHex` 为空时跳过签名校验；只有通过 `-ldflags "-X main.ReleasePublicKeyHex=<hex>"` 注入公钥的构建才强制要求有效签名。

## 7. 上报问题

发现安全问题请通过仓库 Issues 或维护者公开渠道反馈，避免直接公开可复现的绕过细节。