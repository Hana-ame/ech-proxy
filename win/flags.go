package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"github.com/Hana-ame/ech-proxy/echproxy"
)

const (
	exeSuffix443  = ".443.exe"
	exeSuffix8443 = ".8443.exe"
)

func filenameIs443(name string) bool {
	return strings.HasSuffix(strings.ToLower(filepath.Base(name)), exeSuffix443)
}

func filenameIs8443(name string) bool {
	return strings.HasSuffix(strings.ToLower(filepath.Base(name)), exeSuffix8443)
}

func exeNameIs443() bool {
	return len(os.Args) > 0 && filenameIs443(os.Args[0])
}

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

type CLICommand struct {
	Action           string
	Mode             string
	AllMode          bool
	Addr             string
	FallbackAddr     string
	LocalProxy       bool
	PortalMode       bool
	HTTPMode         bool
	DataDir          string
	ConfigURL        string
	IPMode           string
	ECHHTTP3         bool
	BootstrapIP      string
	NoBrowser        bool
	Verbose          bool
	AllowConnect     bool
	ConnectMode      string
	HostsFile        string
	CAExportPath     string
	SysProxy         SysProxyMode
	EnableTray       bool
	HideConsole      bool
	NoAdScript       bool
	SkipAdScript     bool
	SkipAdBlock      bool
	AdScriptURL      string
	WhitelistURL     string
	PACFile          string
	NoLocalPAC       bool
	BypassURL        string
	BypassFile       string
	NoLocalBypass    bool
	AdultSitesURL    string
	BlocklistURL     string
	AdScriptInterval time.Duration
	NoAutoUpdate     bool
	FallbackProxy    string
	ProxyServerAddr  string
	LogDir           string
	LogFile          string
	NoLogFile        bool
	ProbeHost        string
	ProbeMode        string
	ProbePath        string
	ProbeTimeout     time.Duration
	DiagTest         string
	DiagPort         int
	DiagSNI          string
	DiagCookie       string
	Auth             *echproxy.AuthConfig
}

func envBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// sanitizeDanglingModeArgs 容错处理用户误传空 -mode（例如 `.\ech.443.exe -mode -ip 4` 或 `-mode -4`）：
// 当 -mode / --mode 后紧跟另一个以 "-" 开头的 flag 或位于末尾时，自动剥离该悬空 -mode，避免吞掉后续 flag。
func sanitizeDanglingModeArgs(args []string) []string {
	if len(args) == 0 {
		return args
	}
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "-mode" || a == "--mode" {
			if i+1 >= len(args) || strings.HasPrefix(strings.TrimSpace(args[i+1]), "-") {
				continue
			}
		}
		out = append(out, args[i])
	}
	return out
}

func parseCLIArgs(progName string, args []string, getenv func(string) string) (CLICommand, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	is443 := filenameIs443(progName)
	is8443 := filenameIs8443(progName)
	action := "run"
	subMode := ""
	subAll := true

	restArgs := sanitizeDanglingModeArgs(args)
	if len(restArgs) > 0 && !strings.HasPrefix(restArgs[0], "-") {
		switch strings.ToLower(restArgs[0]) {
		case "run", "serve", "start", "proxy":
			restArgs = restArgs[1:]
		case "help", "flags":
			action, restArgs = "help", restArgs[1:]
		case "update", "upgrade", "self-update":
			action, restArgs = "update", restArgs[1:]
		case "all":
			subAll, restArgs = true, restArgs[1:]
		case "local", "443":
			if !is443 {
				return CLICommand{}, fmt.Errorf("文件名 %q 不匹配 .*.443.exe：禁止开启 443 方案", filepath.Base(progName))
			}
			subMode, restArgs = "local", restArgs[1:]
		case "portal", "8443":
			if !is8443 {
				return CLICommand{}, fmt.Errorf("文件名 %q 不包含 .8443.exe：显式 portal 子命令要求文件名为 *.8443.exe（默认二进制已在后台静默兼容运行 8443 方案）", filepath.Base(progName))
			}
			subMode, restArgs = "portal", restArgs[1:]
		case "check", "validate":
			action, restArgs = "check", restArgs[1:]
		case "probe":
			action, restArgs = "probe", restArgs[1:]
		case "diag", "test":
			action, restArgs = "diag", restArgs[1:]
		case "pac":
			action, restArgs = "pac", restArgs[1:]
		case "version":
			action, restArgs = "version", restArgs[1:]
		case "hosts":
			action, restArgs = "hosts-print", restArgs[1:]
			if len(restArgs) > 0 && !strings.HasPrefix(restArgs[0], "-") {
				switch strings.ToLower(restArgs[0]) {
				case "print", "show":
					action, restArgs = "hosts-print", restArgs[1:]
				case "apply", "install", "sync":
					action, restArgs = "hosts-apply", restArgs[1:]
				case "clean", "remove", "uninstall":
					action, restArgs = "hosts-clean", restArgs[1:]
				}
			}
		case "ca", "cert":
			action, restArgs = "ca-status", restArgs[1:]
			if len(restArgs) > 0 && !strings.HasPrefix(restArgs[0], "-") {
				switch strings.ToLower(restArgs[0]) {
				case "status", "path":
					action, restArgs = "ca-status", restArgs[1:]
				case "export":
					action, restArgs = "ca-export", restArgs[1:]
				case "install", "trust":
					action, restArgs = "ca-install", restArgs[1:]
				case "uninstall", "remove", "delete", "clean", "untrust":
					action, restArgs = "ca-uninstall", restArgs[1:]
				}
			}
		case "sysproxy":
			action, restArgs = "sysproxy-status", restArgs[1:]
			if len(restArgs) > 0 && !strings.HasPrefix(restArgs[0], "-") {
				switch strings.ToLower(restArgs[0]) {
				case "pac", "auto":
					action, restArgs = "sysproxy-pac", restArgs[1:]
				case "global", "http", "all":
					action, restArgs = "sysproxy-global", restArgs[1:]
				case "clear", "off", "disable", "direct":
					action, restArgs = "sysproxy-clear", restArgs[1:]
				case "status", "show":
					action, restArgs = "sysproxy-status", restArgs[1:]
				}
			}
		case "logs", "log":
			action, restArgs = "logs-path", restArgs[1:]
			if len(restArgs) > 0 && !strings.HasPrefix(restArgs[0], "-") {
				switch strings.ToLower(restArgs[0]) {
				case "path", "status", "dir":
					action, restArgs = "logs-path", restArgs[1:]
				case "tail", "show", "cat", "print":
					action, restArgs = "logs-tail", restArgs[1:]
				case "crash":
					action, restArgs = "logs-crash", restArgs[1:]
				case "clean", "clear":
					action, restArgs = "logs-clean", restArgs[1:]
				}
			}
		}
	}

	defaultAddr := "127.0.0.1:8443"
	if is443 {
		defaultAddr = "127.0.0.1:443"
	}

	defaultInterval := echproxy.DefaultAdScriptInterval
	if envInt := strings.TrimSpace(getenv("ECH_PROXY_AD_SCRIPT_INTERVAL")); envInt != "" {
		if d, err := time.ParseDuration(envInt); err == nil && d > 0 {
			defaultInterval = d
		}
	}

	defaultIPModeEnv := strings.TrimSpace(getenv("IP_MODE"))
	if defaultIPModeEnv == "" {
		defaultIPModeEnv = strings.TrimSpace(getenv("ECH_PROXY_IPMODE"))
	}
	if defaultIPModeEnv == "" {
		defaultIPModeEnv = "ipv4"
	}

	defaultWhitelistEnv := strings.TrimSpace(getenv("ECH_PROXY_WHITELIST_URL"))
	if defaultWhitelistEnv == "" {
		defaultWhitelistEnv = strings.TrimSpace(getenv("ECH_PROXY_ADULT_DOMAINS_URL"))
	}

	fs := flag.NewFlagSet(progName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	flag4 := fs.Bool("4", false, "强制 v4 出口")
	flag6 := fs.Bool("6", false, "强制 v6 出口")
	flagDual := fs.Bool("dual", false, "双端出口")
	echH3Flag := fs.Bool("ech-h3", envBool(getenv("ECH_PROXY_ECH_H3")), "启用 HTTP/3 作为 ECH 通道备选方案（默认关闭）")
	allFlag := fs.Bool("all", subAll || envBool(getenv("ECH_PROXY_ALL")), "全局模式")
	skipAdScript := fs.Bool("skip-ad-script", envBool(getenv("ECH_PROXY_SKIP_AD_SCRIPT")) || envBool(getenv("ECH_PROXY_NO_AD_SCRIPT")), "跳过脚本注入步骤")
	skipAdBlock := fs.Bool("skip-ad-block", envBool(getenv("ECH_PROXY_SKIP_AD_BLOCK")), "跳过内容过滤步骤")

	modeFlag := fs.String("mode", subMode, "运行模式")
	addr := fs.String("addr", defaultAddr, "监听地址")
	localProxy := fs.Bool("local", is443, "启用 443 模式")
	dataDir := fs.String("data-dir", getenv("ECH_PROXY_DATA_DIR"), "数据目录")
	configURL := fs.String("config", getenv("ECH_PROXY_CONFIG"), "upstream.json 地址")
	ipModeFlag := fs.String("ipmode", defaultIPModeEnv, "出口协议族")
	ipModeDash := fs.String("ip-mode", "", "出口协议族别名")
	ipModeShort := fs.String("ip", "", "出口协议族别名 (-ip 4 / -ip 6 / -ip dual)")
	localIP := fs.String("local-ip", getenv("LOCALIP"), "DoH 引导 IP")
	httpMode := fs.Bool("http", false, "HTTP 明文模式")
	noBrowser := fs.Bool("no-browser", false, "不自动打开浏览器")
	verbose := fs.Bool("v", false, "详细日志")
	sysProxyFlag := fs.String("sys-proxy", getenv("ECH_PROXY_SYS_PROXY"), "系统代理模式")
	noTray := fs.Bool("no-tray", false, "禁用托盘")
	hideConsole := fs.Bool("hide-console", false, "隐藏控制台")
	whitelistURL := fs.String("whitelist-url", defaultWhitelistEnv, "pac.txt 地址")
	// 本地 pac.txt 优先：默认自动探测程序同目录 / 数据目录 / 当前目录下的 pac.txt，
	// 存在即用它（离线可用），不存在才用 -whitelist-url / 内置在线地址。
	pacFile := fs.String("pac-file", getenv("ECH_PROXY_PAC_FILE"), "本地 pac.txt 路径（存在则默认优先使用）")
	noLocalPAC := fs.Bool("no-local-pac", envBool(getenv("ECH_PROXY_NO_LOCAL_PAC")), "忽略本地 pac.txt，强制使用在线白名单")
	bypassURL := fs.String("bypass-url", getenv("ECH_PROXY_BYPASS_URL"), "bypass.txt 地址（命中域名直接转交上游全局代理）")
	bypassFile := fs.String("bypass-file", getenv("ECH_PROXY_BYPASS_FILE"), "本地 bypass.txt 路径（存在则默认优先使用）")
	noLocalBypass := fs.Bool("no-local-bypass", envBool(getenv("ECH_PROXY_NO_LOCAL_BYPASS")), "忽略本地 bypass.txt，强制使用在线绕过名单")
	adultSitesURL := fs.String("adult-sites-url", getenv("ECH_PROXY_ADULT_SITES_URL"), "自定义站点清单地址")
	adultDomainsAlias := fs.String("adult-domains-url", "", "pac.txt 别名")
	blocklistURL := fs.String("blocklist-url", getenv("ECH_PROXY_BLOCKLIST_URL"), "自定义补充规则地址")
	noAdScriptAlias := fs.Bool("no-ad-script", false, "--skip-ad-script 别名")
	disableScriptAlias := fs.Bool("disable-ad-script", false, "--skip-ad-script 别名")
	adScriptURL := fs.String("ad-script-url", getenv("ECH_PROXY_AD_SCRIPT_URL"), "自定义脚本地址")
	adScriptInterval := fs.Duration("ad-script-interval", defaultInterval, "自动更新间隔")
	updateNow := fs.Bool("update", false, "立即更新")
	checkUpdateAlias := fs.Bool("check-update", false, "立即更新")
	noAutoUpdate := fs.Bool("no-auto-update", envBool(getenv("ECH_PROXY_NO_AUTO_UPDATE")), "禁用自动更新")
	fallbackProxy := fs.String("fallback", getenv("ECH_PROXY_FALLBACK"), "上游代理兜底（直连分片被封时无感逃逸，如 127.0.0.1:10809 / socks5://127.0.0.1:10808）")
	// proxy-server 出口：默认为空（不开启）。设置即开启一个独立监听端口，
	// 提供 api-pack proxy_host 兼容的反代；上游请求全部经 fragment/sni/ech 转发。
	proxyServerAddr := fs.String("proxy-server", getenv("ECH_PROXY_PROXY_SERVER"), "额外出口（api-pack proxy_host 兼容，默认关闭）：设置监听地址即开启，如 127.0.0.1:8080")
	logDir := fs.String("log-dir", getenv("ECH_PROXY_LOG_DIR"), "日志目录")
	logFile := fs.String("log-file", getenv("ECH_PROXY_LOG_FILE"), "日志文件")
	noLogFile := fs.Bool("no-log-file", envBool(getenv("ECH_PROXY_NO_LOG_FILE")), "禁用日志文件")
	checkConfig := fs.Bool("check-config", false, "校验配置")
	hostsPrint := fs.Bool("hosts-print", false, "打印 hosts")
	hostsApply := fs.Bool("hosts-apply", false, "写入 hosts")
	hostsClean := fs.Bool("hosts-clean", false, "清理 hosts")
	hostsFile := fs.String("hosts-file", "", "hosts 路径")
	caExport := fs.String("ca-export", "", "导出 CA")
	caInstall := fs.Bool("ca-install", false, "安装 CA")
	caUninstall := fs.Bool("ca-uninstall", false, "卸载 CA")
	autostartOn := fs.Bool("autostart", false, "启用开机自启动（写入当前用户 Run 项）")
	autostartOff := fs.Bool("no-autostart", false, "禁用开机自启动（删除 Run 项）")
	autostartStatus := fs.Bool("autostart-status", false, "打印开机自启动状态")
	allowConnect := fs.Bool("allow-connect", true, "允许 CONNECT")
	connectMode := fs.String("connect-mode", echproxy.ConnectModeAuto, "CONNECT 模式")
	probeHost := fs.String("host", getenv("ECH_PROXY_PROBE_HOST"), "probe: 目标域名")
	// 注意：不能用全局 -mode。全局 -mode 只接受运行方案（smart/local/portal/http），
	// 传 transport 名会被 parseCLIArgs 判为 unknown -mode 而直接报错退出。
	probeMode := fs.String("transport", getenv("ECH_PROXY_PROBE_TRANSPORT"), "probe: 只测指定通道 (direct|fragment|sni-front|sni-none|ech-cf|ech-self|auto)")
	probePath := fs.String("path", getenv("ECH_PROXY_PROBE_PATH"), "probe: 请求路径")
	probeTimeout := fs.Duration("timeout", 20*time.Second, "probe: 单模式超时")
	diagTest := fs.String("test", getenv("ECH_PROXY_DIAG_TEST"), "diag: 要单独测试的功能 (dns|tcp|tls|http|transport|cookie|fallback|config|pac|all)")
	diagPort := fs.Int("port", 0, "diag: 目标端口（默认 443）")
	diagSNI := fs.String("sni", getenv("ECH_PROXY_DIAG_SNI"), "diag: tls 测试用真实 SNI(real) 还是伪装 SNI(fake)")
	diagCookie := fs.String("cookie", getenv("ECH_PROXY_DIAG_COOKIE"), "diag: cookie 测试携带的请求 Cookie 头")
	token := fs.String("token", getenv("ECH_PROXY_TOKEN"), "Token")
	user := fs.String("user", getenv("ECH_PROXY_USER"), "User")
	pass := fs.String("pass", getenv("ECH_PROXY_PASS"), "Pass")

	if err := fs.Parse(restArgs); err != nil {
		if err == flag.ErrHelp {
			return CLICommand{Action: "help"}, nil
		}
		return CLICommand{}, err
	}

	switch {
	case *updateNow || *checkUpdateAlias:
		action = "update"
	case *checkConfig:
		action = "check"
	case *hostsApply:
		action = "hosts-apply"
	case *hostsClean:
		action = "hosts-clean"
	case *hostsPrint:
		action = "hosts-print"
	case *caInstall:
		action = "ca-install"
	case *caUninstall:
		action = "ca-uninstall"
	case *caExport != "":
		action = "ca-export"
	case *autostartOn:
		action = "autostart"
	case *autostartOff:
		action = "autostart-off"
	case *autostartStatus:
		action = "autostart-status"
	}
	if action == "ca-export" && *caExport == "" && fs.NArg() > 0 {
		*caExport = fs.Arg(0)
	}

	allMode := *allFlag
	portalMode := is8443
	resolvedMode := strings.ToLower(strings.TrimSpace(*modeFlag))
	switch resolvedMode {
	case "all", "global":
		allMode, resolvedMode = true, "smart"
	case "local", "443":
		if !is443 {
			return CLICommand{}, fmt.Errorf("文件名 %q 不匹配 .*.443.exe：禁止开启 443 方案", filepath.Base(progName))
		}
		*localProxy = true
		if *addr == "127.0.0.1:8443" {
			*addr = "127.0.0.1:443"
		}
	case "http":
		*httpMode = true
	case "portal", "8443":
		if !is8443 {
			return CLICommand{}, fmt.Errorf("文件名 %q 不包含 .8443.exe：8443 方案要求文件名为 *.8443.exe", filepath.Base(progName))
		}
		*localProxy, portalMode = false, true
	case "", "smart", "auto", "whitelist":
		if is443 {
			*localProxy, resolvedMode = true, "local"
		} else if is8443 {
			*localProxy, portalMode, resolvedMode = false, true, "portal"
		} else if *httpMode {
			resolvedMode = "http"
		} else {
			resolvedMode = "smart"
		}
	default:
		return CLICommand{}, fmt.Errorf("unknown -mode %q", *modeFlag)
	}

	if !is443 {
		if *localProxy || flagWasPassed(fs, "local") {
			return CLICommand{}, fmt.Errorf("文件名 %q 不匹配 .*.443.exe：禁止运行 443 方案代码", filepath.Base(progName))
		}
		if echproxy.IsPort443(*addr) {
			return CLICommand{}, fmt.Errorf("文件名 %q 不匹配 .*.443.exe：禁止监听 443 端口 (%s)", filepath.Base(progName), *addr)
		}
		*localProxy = false
	} else {
		// 在命名为 .*.443.exe 的时候，只有 443 方案（listen 443）会被开启，其他都不会运行
		*localProxy = true
		portalMode = false
		if !echproxy.IsPort443(*addr) {
			return CLICommand{}, fmt.Errorf("443 方案 (.*.443.exe) 只与 listen 443 有关，禁止监听非 443 端口 (%s)", *addr)
		}
	}
	if *localProxy && *httpMode {
		return CLICommand{}, fmt.Errorf("-local 与 -http 互斥")
	}

	// proxy-server 出口绝不占用 443：443 是 .*.443.exe 专用监听端口，避免两个出口抢同一端口。
	if ps := strings.TrimSpace(*proxyServerAddr); ps != "" && echproxy.IsPort443(ps) {
		return CLICommand{}, fmt.Errorf("-proxy-server 禁止监听 443 端口 (%s)", ps)
	}
	shorthandCount := 0
	for _, b := range []bool{*flag4, *flag6, *flagDual} {
		if b {
			shorthandCount++
		}
	}
	if shorthandCount > 1 {
		return CLICommand{}, fmt.Errorf("-4, -6, -dual 互斥")
	}
	rawIPMode := strings.TrimSpace(*ipModeFlag)
	if flagWasPassed(fs, "ip-mode") || strings.TrimSpace(*ipModeDash) != "" {
		rawIPMode = strings.TrimSpace(*ipModeDash)
	}
	if flagWasPassed(fs, "ip") || strings.TrimSpace(*ipModeShort) != "" {
		rawIPMode = strings.TrimSpace(*ipModeShort)
	}
	switch {
	case *flag4:
		rawIPMode = "v4"
	case *flag6:
		rawIPMode = "v6"
	case *flagDual:
		rawIPMode = "dual"
	}
	normalizedIPMode, ipErr := echproxy.ValidateIPMode(rawIPMode)
	if ipErr != nil {
		return CLICommand{}, ipErr
	}

	var sysProxyMode SysProxyMode
	if *localProxy {
		// 443 方案下其他功能一律不运行
		sysProxyMode = SysProxyOff
	} else if strings.TrimSpace(*sysProxyFlag) != "" {
		m, err := NormalizeSysProxyMode(*sysProxyFlag)
		if err != nil {
			return CLICommand{}, err
		}
		sysProxyMode = m
	} else if portalMode {
		sysProxyMode = SysProxyOff
	} else {
		sysProxyMode = SysProxyPAC
	}

	resolvedWhitelistURL := strings.TrimSpace(*whitelistURL)
	if resolvedWhitelistURL == "" {
		resolvedWhitelistURL = strings.TrimSpace(*adultDomainsAlias)
	}
	// 443 方案只和 listen 443 有关系，绝不设置 FallbackAddr 到 8443
	fallbackAddr := ""
	resolvedSkipAdScript := *skipAdScript || *noAdScriptAlias || *disableScriptAlias

	enableTray := !*noTray && !*localProxy
	noAutoUpd := *noAutoUpdate || *localProxy
	allowConn := *allowConnect && !*localProxy

	return CLICommand{
		Action:           action,
		Mode:             resolvedMode,
		AllMode:          allMode && !*localProxy,
		Addr:             *addr,
		FallbackAddr:     fallbackAddr,
		LocalProxy:       *localProxy,
		PortalMode:       portalMode,
		HTTPMode:         *httpMode,
		DataDir:          *dataDir,
		ConfigURL:        *configURL,
		IPMode:           normalizedIPMode,
		ECHHTTP3:         *echH3Flag,
		BootstrapIP:      *localIP,
		NoBrowser:        *noBrowser || *localProxy,
		Verbose:          *verbose,
		AllowConnect:     allowConn,
		ConnectMode:      *connectMode,
		HostsFile:        *hostsFile,
		CAExportPath:     *caExport,
		SysProxy:         sysProxyMode,
		EnableTray:       enableTray,
		HideConsole:      *hideConsole,
		NoAdScript:       resolvedSkipAdScript,
		SkipAdScript:     resolvedSkipAdScript,
		SkipAdBlock:      *skipAdBlock,
		AdScriptURL:      strings.TrimSpace(*adScriptURL),
		WhitelistURL:     resolvedWhitelistURL,
		PACFile:          strings.TrimSpace(*pacFile),
		NoLocalPAC:       *noLocalPAC,
		BypassURL:        strings.TrimSpace(*bypassURL),
		BypassFile:       strings.TrimSpace(*bypassFile),
		NoLocalBypass:    *noLocalBypass,
		AdultSitesURL:    strings.TrimSpace(*adultSitesURL),
		BlocklistURL:     strings.TrimSpace(*blocklistURL),
		AdScriptInterval: *adScriptInterval,
		NoAutoUpdate:     noAutoUpd,
		FallbackProxy:    strings.TrimSpace(*fallbackProxy),
		ProxyServerAddr:  strings.TrimSpace(*proxyServerAddr),
		LogDir:           strings.TrimSpace(*logDir),
		LogFile:          strings.TrimSpace(*logFile),
		NoLogFile:        *noLogFile,
		ProbeHost:        strings.TrimSpace(*probeHost),
		ProbeMode:        strings.TrimSpace(*probeMode),
		ProbePath:        strings.TrimSpace(*probePath),
		ProbeTimeout:     *probeTimeout,
		DiagTest:         strings.TrimSpace(*diagTest),
		DiagPort:         *diagPort,
		DiagSNI:          strings.TrimSpace(*diagSNI),
		DiagCookie:       strings.TrimSpace(*diagCookie),
		Auth: &echproxy.AuthConfig{
			Token:    strings.TrimSpace(*token),
			Username: strings.TrimSpace(*user),
			Password: strings.TrimSpace(*pass),
		},
	}, nil
}

func flagWasPassed(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func resolveLogDir(cmd CLICommand) string {
	if cmd.LogFile != "" {
		return filepath.Dir(cmd.LogFile)
	}
	if cmd.LogDir != "" {
		return cmd.LogDir
	}
	return echproxy.DefaultLogDir(resolveDataDir(cmd))
}

// resolveDataDir 返回生效的数据目录：显式 -data-dir 优先，否则用 echproxy 的默认探测结果。
// 本地 pac.txt 的自动探测候选（<dataDir>/pac.txt）与日志目录共用同一个 dataDir，保证两处口径一致。
func resolveDataDir(cmd CLICommand) string {
	if d := strings.TrimSpace(cmd.DataDir); d != "" {
		return d
	}
	d, _ := echproxy.DefaultDataDir()
	return d
}

