package main

func FlagOverviewText() string {
	return `=== ech-proxy 命令行 Flag 一览 ===
  三种运行方案（高内聚、完全解耦）:
    ech-proxy.exe       [默认主流 PAC 方案] 本地 CA MITM + DoH/SNI/ECH/Fragment + pac.txt（默认 8443，自适应任意端口；8443 方案在后台静默兼容运行）
    .*.443.exe          [443 方案] 只与 listen 443 有关，仅监听 443 端口（本地 CA + SNI/ECH），其余功能一律不运行
    *.8443.exe          [8443 方案] 公网真实证书门户反代（加载 certs/l.moonchan.xyz/ 与 upstream.json，静默非阻塞兼容）

  出口与路由模式 Flag:
    -4                  强制 v4 出口 (IPv4 only，默认)
    -6                  强制 v6 出口 (IPv6 only)
    -dual               双端出口 (IPv4 + IPv6 双栈)
    -ech-h3             启用 HTTP/3 作为 ECH 通道备选方案（默认关闭，SNI 绝不使用，托盘可热切换）
    -all                开启全局模式（无视 pac.txt 白名单，所有网站均通过 ech-proxy 代理）
                        （托盘右键菜单「全代理模式」可随时热切换，无需重启）

  远程配置 Flag:
    -whitelist-url      自定义 pac.txt 代理白名单地址（默认 https://4545810.xyz/pac.txt）
                        （显式指定后不再使用本地 pac.txt）
    -pac-file           显式指定本地 pac.txt 路径（默认自动探测：程序同目录 → 数据目录 → 当前目录）
    -no-local-pac       忽略本地 pac.txt，强制使用在线白名单
                        本地 pac.txt 存在则默认优先使用：离线可用，改文件约 30s 内热加载，无需重启
    -bypass-url         自定义 bypass.txt 绕过名单地址（默认 https://4545810.xyz/bypass.txt）
                        命中 bypass.txt 的域名跳过 ech-proxy，直接走上游全局代理（-fallback）
    -bypass-file        显式指定本地 bypass.txt 路径（默认自动探测：程序同目录 → 数据目录 → 当前目录）
    -no-local-bypass    忽略本地 bypass.txt，强制使用在线绕过名单

  诊断子命令（一次性真实请求，不启动监听、不改系统代理与 hosts）:
    probe -host <域名>   逐通道诊断：direct / fragment / sni-front / sni-none / ech-cf / ech-self 各打一次并打印状态码与错误
      -transport <通道>  只测指定通道（direct|fragment|sni-front|sni-none|ech-cf|ech-self|auto）
      -path <路径>       请求路径（默认 /）
      -timeout <时长>    单通道超时（默认 20s）
      例：ech-proxy probe -host steamcommunity.com -ip 4

    diag -test <功能>    一次只测一个功能，把「all transport modes failed」拆到具体层
      dns       DoH 解析：列出解析到的 IP 与所用 DoH 端点
      tcp       逐 IP 建连计时：区分黑洞(timeout) / RST / refused
      tls       TLS 握手：版本、套件、ALPN、证书签发者与 hostname 校验（-sni real|fake）
      http      单通道完整 GET 并打印响应头（-transport 选通道）
      transport 逐通道 HTTP（等价于 probe）
      cookie    原域名模式 Set-Cookie 透传：Domain 是否被改写成请求 host
      fallback  只测上游兜底代理（-fallback）能否打通
      config    拉取/校验上游配置，打印目标域名命中的 upstream
      pac       目标域名在 PAC 白名单里是否命中
      all       依次跑 dns → tcp → tls → http → fallback
      例：ech-proxy diag -test dns -host manhuagui.com -ip 4
          ech-proxy diag -test tls -host manhuagui.com -sni fake
          ech-proxy diag -test cookie -host www.pixiv.net
          ech-proxy diag -test fallback -host manhuagui.com -fallback 127.0.0.1:10809

  CA 证书与自动更新子命令 / Flag:
    ca install          一键安装本地 CA 根证书 (-ca-install)
    ca uninstall        一键卸载本地 CA 根证书 (-ca-uninstall)
    update              立即检查并下载最新 Release 更新 (-update / --check-update)

  其他参数:
    -addr <host:port>   监听地址（PAC 方案默认 127.0.0.1:8443，支持任意非 443 端口）
    -hide-console       启动后隐藏控制台窗口到系统托盘
    -fallback <代理>    上游代理兜底：直连分片被封时无感逃逸（443 方案下同样生效）
                        例：-fallback 127.0.0.1:10809 / -fallback socks5://127.0.0.1:10808
    -proxy-server <地址> 额外出口（api-pack proxy_host 兼容，默认关闭）：
                        设置监听地址即开启，如 -proxy-server 127.0.0.1:8080
                        客户端无需装 CA / 不改系统代理，用 ?proxy_host=<域名>（或 X-Host 头 /
                        params base64 JSON）指定目标，proxy_scheme/proxy_referer/proxy_cookie 覆盖请求头；
                        上游请求全部经 fragment/sni/ech 转发，直连被封时同样回落 -fallback。
                        安全边界：监听非回环地址（如 0.0.0.0:8080 / :8080）时必须同时配置
                        -token 或 -user/-pass，否则拒绝启动；回环地址（127.0.0.1/localhost/::1）可不带认证。
                        例：curl "http://127.0.0.1:8080/" -H "X-Host: example.com"
    -autostart          启用开机自启动（写入当前用户 Run 项）
    -no-autostart       禁用开机自启动（删除 Run 项）
    -autostart-status   打印开机自启动状态
    -no-tray            禁用系统托盘图标
    -local-ip <ip>      指定首选 DoH 引导 IP
    -v                  输出逐请求详细调试日志
`
}
