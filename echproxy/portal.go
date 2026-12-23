package echproxy

import (
	"context"
	_ "embed"
	"html"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/certstore"
	"github.com/Hana-ame/ech-proxy/echproxy/config"
	"github.com/Hana-ame/ech-proxy/echproxy/cookie"
	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/logger"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"github.com/Hana-ame/ech-proxy/echproxy/rewrite"
	"github.com/gin-gonic/gin"
)

//go:embed assets/index.html
var indexHTML string

const (
	indexHost   = "l.moonchan.xyz"
	defaultPort = "8443"
)

type EngineOptions struct {
	Config    *config.Config
	CertStore *certstore.Store
	Auth      *AuthConfig
	Limiter   *TunnelLimiter
	AdScript  *rewrite.AdScriptManager
	Logger    *logger.Manager
	AllMode   bool
	IPMode    string
	Port      uint16
	DataDir   string
}

func NewEngine(cfg *config.Config) *gin.Engine {
	return NewEngineWithOptions(EngineOptions{Config: cfg})
}

// New443Engine 构建 443 方案专属的极简反代引擎：
//   - 仅处理 443 原域名 HTTPS 流量，完全透传，不挂载 PAC、广告脚本、CORS 注入或 8443 门户路由。
func New443Engine(_ *certstore.Store, auth *AuthConfig) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	// 不信任任何 X-Forwarded-For：本代理是客户端直连的本地/边缘服务，前面不会有反向代理。
	// gin 默认信任所有来源，c.ClientIP() 会直接采信请求头，攻击者轮换该头即可绕过
	// AuthConfig 的单 IP 失败限速，并把 failures map 撑到清扫阈值。
	r.SetTrustedProxies(nil)
	r.Use(gin.Recovery())
	emptyCfg := &config.Config{}
	proxyHandler := ProxyHandlerWithConfig(emptyCfg, auth, nil)
	r.NoRoute(proxyHandler)
	return r
}

func NewEngineWithOptions(opts EngineOptions) *gin.Engine {
	cfg := opts.Config
	if cfg == nil {
		cfg = &config.Config{}
	}
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	// 同 New443Engine：不信任 X-Forwarded-For，避免伪造该头绕过鉴权限速。
	r.SetTrustedProxies(nil)
	r.Use(gin.Recovery(), corsMiddleware())

	seedCookiesFromConfig(cfg)
	proxyHandler := ProxyHandlerWithConfig(cfg, opts.Auth, opts.AdScript)

	r.Use(func(c *gin.Context) {
		host := netdial.CleanHost(c.Request.Host)
		if !isPortalOrLocalAdminHost(host) &&
			c.Request.URL.Path != "/__ech_proxy__/ads.js" &&
			c.Request.URL.Path != "/__ech_proxy__/ad_script.js" {
			proxyHandler(c)
			c.Abort()
			return
		}
		c.Next()
	})

	r.GET("/healthz", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	serveAdScriptEndpoint := func(c *gin.Context) {
		c.Header("Content-Type", "application/javascript; charset=utf-8")
		c.Header("Cache-Control", "no-store, no-cache, must-revalidate")
		if opts.AdScript == nil || !opts.AdScript.Enabled() {
			c.String(http.StatusOK, "/* ech-proxy ads.js is skipped (--skip-ad-script) */\n")
			return
		}
		if c.Query("refresh") == "1" && adminRequestAllowed(c, opts.Auth) {
			_, _ = opts.AdScript.RefreshOnce()
		}
		c.Data(http.StatusOK, "application/javascript; charset=utf-8", opts.AdScript.ScriptBytes())
	}
	r.GET("/__ech_proxy__/ads.js", serveAdScriptEndpoint)
	r.GET("/__ech_proxy__/ad_script.js", serveAdScriptEndpoint)

	r.GET("/debug/log", func(c *gin.Context) {
		// 管理/诊断端点仅允许回环客户端或通过认证的远程客户端访问，避免公网门户无鉴权泄露日志。
		if !adminRequestAllowed(c, opts.Auth) {
			c.String(http.StatusNotFound, "not found")
			return
		}
		logMgr := opts.Logger
		if logMgr == nil {
			logMgr = logger.Default()
		}
		if c.Query("crash") == "1" && logMgr != nil && logMgr.CrashLogPath() != "" {
			if data, err := os.ReadFile(logMgr.CrashLogPath()); err == nil {
				c.Header("Content-Type", "text/plain; charset=utf-8")
				c.Header("Content-Disposition", `attachment; filename="ech-proxy-crash-latest.log"`)
				c.Data(http.StatusOK, "text/plain; charset=utf-8", data)
				return
			}
			c.String(http.StatusNotFound, "no crash log recorded")
			return
		}
		if c.Query("download") == "1" && logMgr != nil && logMgr.LogFilePath() != "" {
			logMgr.Sync()
			if data, err := os.ReadFile(logMgr.LogFilePath()); err == nil {
				c.Header("Content-Type", "text/plain; charset=utf-8")
				c.Header("Content-Disposition", `attachment; filename="ech-proxy.log"`)
				c.Data(http.StatusOK, "text/plain; charset=utf-8", data)
				return
			}
		}
		c.Header("Content-Type", "text/plain; charset=utf-8")
		if logMgr != nil {
			c.String(http.StatusOK, logMgr.RecentLines(300))
			return
		}
		c.String(http.StatusOK, "local logger is not initialized")
	})

	r.GET("/statusz", func(c *gin.Context) {
		if !adminRequestAllowed(c, opts.Auth) {
			c.String(http.StatusNotFound, "not found")
			return
		}
		caPath, caValid := "", ""
		if opts.CertStore != nil {
			caPath = opts.CertStore.CAPath()
			if !opts.CertStore.CAValidUntil().IsZero() {
				caValid = opts.CertStore.CAValidUntil().Format("2006-01-02")
			}
		}
		activeTunnels := 0
		if opts.Limiter != nil {
			activeTunnels = opts.Limiter.ActiveCount()
		}
		adEnabled, skipAdScript, skipAdBlock := false, true, false
		allMode := opts.AllMode
		adSource, adVersion := "disabled", ""
		whitelistCount, bypassCount, adultSitesCount, blocklistCount := 0, 0, 0, 0
		whitelistSource, whitelistKind, whitelistPath := DefaultWhitelistURL, WhitelistKindRemote, ""
		bypassSource, bypassKind, bypassPath := DefaultBypassURL, WhitelistKindRemote, ""
		if opts.AdScript != nil {
			adEnabled = opts.AdScript.Enabled()
			skipAdScript = opts.AdScript.SkipAdScript()
			skipAdBlock = opts.AdScript.SkipAdBlock()
			// 以 AdScriptManager 的运行期值为准；opts.AllMode 只是启动时的值拷贝，
			// 用「或」会把 /proxy.pac 同一个静态 true 钉死，导致运行期无法关闭 all 模式。
			allMode = opts.AdScript.AllMode()
			adSource = opts.AdScript.Source()
			adVersion = opts.AdScript.VersionHash()
			whitelistCount = len(opts.AdScript.Whitelist())
			adultSitesCount = len(opts.AdScript.AdultSites())
			bl := opts.AdScript.Blocklist()
			blocklistCount = len(bl.Domains) + len(bl.Selectors)
			whitelistSource = opts.AdScript.WhitelistURL()
			whitelistKind = opts.AdScript.WhitelistSourceKind()
			whitelistPath = opts.AdScript.WhitelistLocalPath()
			bypassCount = len(opts.AdScript.BypassList())
			bypassSource = opts.AdScript.BypassURL()
			bypassKind = opts.AdScript.BypassSourceKind()
			bypassPath = opts.AdScript.BypassLocalPath()
		}
		logFile := ""
		if opts.Logger != nil {
			logFile = opts.Logger.LogFilePath()
		} else if logger.Default() != nil {
			logFile = logger.Default().LogFilePath()
		}
		upstreams, _ := cfg.Snapshot()
		c.JSON(http.StatusOK, gin.H{
			"status":            "ok",
			"upstreams":         len(upstreams),
			"ca_path":           caPath,
			"ca_valid_until":    caValid,
			"active_tunnels":    activeTunnels,
			"auth_enabled":      opts.Auth != nil && opts.Auth.Enabled(),
			"all_mode":          allMode,
			"ip_mode":           netdial.FormatIPMode(cloudflare_ech.GetIPMode()),
			"ech_h3_enabled":    cloudflare_ech.GetECHHTTP3(),
			"doh_primary":       cloudflare_ech.PrimaryDoHURL(),
			"doh_secondary":     cloudflare_ech.SecondaryDoHURL(),
			"ad_script_enabled": adEnabled,
			"skip_ad_script":    skipAdScript,
			"skip_ad_block":     skipAdBlock,
			"ad_script_source":  adSource,
			"ad_script_version": adVersion,
			"whitelist_count":   whitelistCount,
			"whitelist_source":  whitelistSource,
			"whitelist_kind":    whitelistKind,
			"whitelist_path":    whitelistPath,
			"bypass_count":      bypassCount,
			"bypass_source":     bypassSource,
			"bypass_kind":       bypassKind,
			"bypass_path":       bypassPath,
			"fallback_hits":     FallbackHitCount(),
			"adult_sites_count":       adultSitesCount,
			"blocklist_count":         blocklistCount,
			"log_file":                logFile,
			"socks5_enabled":          true,
			"no_mitm_auto_healed":     len(ListAutoNoMITM()),
			"route_cache_count":       cloudflare_ech.RouteCacheCount(),
			"pinned_routes_count":     len(cloudflare_ech.ListPinnedRoutes()),
			"fallback_proxy":          GetFallbackProxy(),
		})
	})

	caDownloadHandler := func(c *gin.Context) {
		if opts.CertStore == nil {
			c.String(http.StatusNotFound, "local CA store is not initialized")
			return
		}
		pemBytes, err := opts.CertStore.CAPEM()
		if err != nil {
			c.String(http.StatusInternalServerError, "export CA: %v", err)
			return
		}
		c.Header("Content-Type", "application/x-x509-ca-cert")
		c.Header("Content-Disposition", `attachment; filename="ech-proxy-ca.crt"`)
		c.Data(http.StatusOK, "application/x-x509-ca-cert", pemBytes)
	}
	r.GET("/ca.pem", caDownloadHandler)
	r.GET("/ca.crt", caDownloadHandler)

	// PAC 自动代理脚本：严格仅依据 pac.txt 白名单（与 upstream.json 完全解耦），且自适应任意监听端口
	r.GET("/proxy.pac", func(c *gin.Context) {
		portStr := defaultPort
		if opts.Port > 0 {
			portStr = strconv.Itoa(int(opts.Port))
		}
		if p := netdial.ExtractPort(c.Request.Host); p != "" {
			portStr = p
		}
		proxyAddr := "127.0.0.1:" + portStr
		// AllMode 的运行期真值以 AdScriptManager 为准（SetAllMode 可热切换）。
		// 早期写法是 opts.AllMode || ..., 而 opts.AllMode 是启动时的值拷贝，
		// 于是「启动开 -all、运行期再关掉」永远关不掉（或关系被静态 true 钉死）。
		global := c.Query("mode") == "all" || c.Query("global") == "1"
		if !global {
			if opts.AdScript != nil {
				global = opts.AdScript.AllMode()
			} else {
				global = opts.AllMode
			}
		}
		var wl, proxyBP, directBP []string
		if opts.AdScript != nil {
			wl = opts.AdScript.Whitelist()
			proxyBP = opts.AdScript.ProxyBypassList()
			directBP = opts.AdScript.DirectBypassList()
		} else {
			directBP = rewrite.DefaultDirectBypassDomains()
		}
		// fallback 仅用于本 PAC 脚本文本内容（BYPASS 与非白名单的客户端侧兜底），绝不在这里修改服务端全局兜底代理：
		// 该路由是 loopback 上的无鉴权 GET，任意网页都能发起，历史上 SetFallbackProxy(fallback)
		// 会让恶意页面一条 GET 就把全局上游代理改成任意地址（安全 issue #39）。
		fallback := c.Query("fallback")
		if strings.TrimSpace(fallback) == "" {
			fallback = GetFallbackProxy()
		}
		pac := config.GeneratePACWithAllRules(nil, proxyAddr, global, fallback, wl, proxyBP, directBP)
		c.Header("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
		c.Header("Cache-Control", "no-store, no-cache, must-revalidate")
		c.String(http.StatusOK, pac)
	})


	// 本地控制面板 API（全部受 adminRequestAllowed 保护：仅本机回环或已认证远程客户端可访问）
	r.GET("/api/config", func(c *gin.Context) {
		if !adminRequestAllowed(c, opts.Auth) {
			c.Status(http.StatusNotFound)
			return
		}
		allMode := opts.AllMode
		adEnabled := false
		if opts.AdScript != nil {
			allMode = opts.AdScript.AllMode()
			adEnabled = opts.AdScript.Enabled()
		}
		c.JSON(http.StatusOK, gin.H{
			"all_mode":          allMode,
			"ip_mode":           cloudflare_ech.GetIPMode(),
			"fallback_proxy":    GetFallbackProxy(),
			"ech_http3":         cloudflare_ech.GetECHHTTP3(),
			"ad_script_enabled": adEnabled,
			"no_mitm_domains":   GetManualNoMITMDomains(),
			"direct_domains":    GetManualDirectDomains(),
			"bypass_domains":    GetManualBypassDomains(),
			"pinned_routes":     cloudflare_ech.ListPinnedRoutes(),
			"auto_no_mitm":      ListAutoNoMITM(),
			"socks5_enabled":    true,
			"port":              opts.Port,
		})
	})

	r.POST("/api/config", func(c *gin.Context) {
		if !adminRequestAllowed(c, opts.Auth) {
			c.Status(http.StatusNotFound)
			return
		}
		var req config.UserConfig
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid json: " + err.Error()})
			return
		}
		if req.AllMode != nil && opts.AdScript != nil {
			opts.AdScript.SetAllMode(*req.AllMode)
		}
		if strings.TrimSpace(req.IPMode) != "" {
			if norm, err := netdial.ValidateIPMode(req.IPMode); err == nil {
				if norm != cloudflare_ech.GetIPMode() {
					cloudflare_ech.SetIPMode(norm)
					cloudflare_ech.ClearAllCachedRoutes()
				}
			}
		}
		SetFallbackProxy(req.FallbackProxy)
		if req.ECHHTTP3 != nil {
			cloudflare_ech.SetECHHTTP3(*req.ECHHTTP3)
		}
		if req.AdScriptEnabled != nil && opts.AdScript != nil {
			opts.AdScript.SetEnabled(*req.AdScriptEnabled)
		}
		SetManualNoMITMDomains(req.NoMITMDomains)
		SetManualDirectDomains(req.DirectDomains)
		SetManualBypassDomains(req.BypassDomains)
		cloudflare_ech.SetPinnedRoutes(req.PinnedRoutes)

		// 实时落盘持久化到 <dataDir>/user_config.json
		allModeVal := opts.AllMode
		adEnabledVal := false
		if opts.AdScript != nil {
			allModeVal = opts.AdScript.AllMode()
			adEnabledVal = opts.AdScript.Enabled()
		}
		h3Val := cloudflare_ech.GetECHHTTP3()
		toSave := &config.UserConfig{
			AllMode:         &allModeVal,
			IPMode:          cloudflare_ech.GetIPMode(),
			FallbackProxy:   GetFallbackProxy(),
			ECHHTTP3:        &h3Val,
			AdScriptEnabled: &adEnabledVal,
			NoMITMDomains:   GetManualNoMITMDomains(),
			DirectDomains:   GetManualDirectDomains(),
			BypassDomains:   GetManualBypassDomains(),
			PinnedRoutes:    cloudflare_ech.ListPinnedRoutes(),
		}
		saveErr := ""
		if opts.DataDir != "" {
			if err := config.SaveUserConfig(opts.DataDir, toSave); err != nil {
				saveErr = err.Error()
			}
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "save_error": saveErr, "config": toSave})
	})

	r.GET("/api/diagnose", func(c *gin.Context) {
		if !adminRequestAllowed(c, opts.Auth) {
			c.Status(http.StatusNotFound)
			return
		}
		host := normalizeRouteHost(c.Query("host"))
		if host == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "missing host parameter"})
			return
		}
		allMode := opts.AllMode
		if opts.AdScript != nil {
			allMode = opts.AdScript.AllMode()
		}
		dec := DecideRoute(host, opts.AdScript, allMode, opts.CertStore == nil)
		ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
		ips, dohErr := cloudflare_ech.ResolveHostIPsByMode(ctx, host, cloudflare_ech.GetIPMode())
		cancel()
		dohErrStr := ""
		if dohErr != nil {
			dohErrStr = dohErr.Error()
		}
		c.JSON(http.StatusOK, gin.H{
			"decision":       dec,
			"doh_ips":        ips,
			"doh_error":      dohErrStr,
			"ip_mode":        cloudflare_ech.GetIPMode(),
			"fallback_proxy": GetFallbackProxy(),
		})
	})

	r.POST("/api/cache/clear", func(c *gin.Context) {
		if !adminRequestAllowed(c, opts.Auth) {
			c.Status(http.StatusNotFound)
			return
		}
		host := normalizeRouteHost(c.Query("host"))
		if host == "" || c.Query("all") == "1" {
			cloudflare_ech.ClearAllCachedRoutes()
			ClearAllAutoNoMITM()
			c.JSON(http.StatusOK, gin.H{"ok": true, "cleared": "all"})
			return
		}
		cloudflare_ech.ClearCachedRoute(host)
		ClearAutoNoMITM(host)
		c.JSON(http.StatusOK, gin.H{"ok": true, "cleared": host})
	})

	r.GET("/hosts.txt", func(c *gin.Context) {
		ip := c.DefaultQuery("ip", "127.0.0.1")
		c.Header("Content-Type", "text/plain; charset=utf-8")
		c.String(http.StatusOK, config.GenerateHostsBlock(cfg, ip))
	})

	r.GET("/", func(c *gin.Context) {
		servePortal(c, cfg)
	})

	r.NoRoute(proxyHandler)
	return r
}

func isPortalOrLocalAdminHost(host string) bool {
	h := netdial.CleanHost(host)
	return h == indexHost || h == "localhost" || h == "127.0.0.1" || h == "::1" || net.ParseIP(h) != nil
}

// adminRequestAllowed 判定管理/诊断类端点是否允许当前请求访问：
//   - 回环客户端（本机托盘、CLI、本机浏览器）始终允许；
//   - 非回环客户端只有在配置了认证（-token 或 -user/-pass）且校验通过时才允许。
//
// 背景：8443 门户方案可以绑定公网地址并提供真实证书，此时 /statusz 与 /debug/log
// 若只做 Host 判定，任何公网访问者都能读取运行状态与完整日志。这里默认拒绝匿名远程访问，
// 返回 404 避免暴露端点存在性。若门户前挂同机反代（如 cloudflared），需在反代层限制这些路径。
func adminRequestAllowed(c *gin.Context, auth *AuthConfig) bool {
	if c == nil {
		return false
	}
	clientIP := c.ClientIP()
	if ip := net.ParseIP(clientIP); ip != nil && ip.IsLoopback() {
		return true
	}
	if auth != nil && auth.Enabled() {
		ok, err := auth.Check(c.Request, clientIP)
		return err == nil && ok
	}
	return false
}

func corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		host := netdial.CleanHost(c.Request.Host)
		// PAC / 443 原域名模式下完全透传，不拦截 OPTIONS 预检请求，也不覆写上游响应的 CORS/安全头
		if config.IsOriginalDomainMode(host) && !isPortalOrLocalAdminHost(host) {
			c.Next()
			return
		}
		rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
		rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
	}
}

func seedCookiesFromConfig(cfg *config.Config) {
	upstreams, _ := cfg.Snapshot()
	for entry, uc := range upstreams {
		// 仅对 8443 门户域名条目播种预置 Cookie，绝不污染原域名模式
		if !config.IsPortalDomain(entry) {
			continue
		}
		if raw := cookie.ReadFixedCookie(uc.Cookie, uc.CookieFile); raw != "" {
			cookie.DefaultJar.Seed(uc.Host, raw)
		}
		if w := uc.Wildcard; w != nil {
			if raw := cookie.ReadFixedCookie(w.Cookie, w.CookieFile); raw != "" {
				cookie.DefaultJar.Seed(strings.TrimPrefix(w.UpstreamSuffix, "."), raw)
			}
		}
	}
}

func servePortal(c *gin.Context, cfg *config.Config) {
	page := strings.Replace(indexHTML, "{{UPSTREAMS}}", renderUpstreamList(cfg, c.Request.Host), 1)
	c.Header("Content-Type", "text/html; charset=utf-8")
	rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
	c.String(http.StatusOK, page)
}

func renderUpstreamList(cfg *config.Config, requestHost string) string {
	var sb strings.Builder
	port := ":" + defaultPort
	if p := netdial.ExtractPort(requestHost); p != "" {
		if p == "443" || p == "80" {
			port = ""
		} else {
			port = ":" + p
		}
	}
	upstreams, _ := cfg.Snapshot()
	entries := cfg.OrderSnapshot()
	if len(entries) == 0 {
		for k := range upstreams {
			entries = append(entries, k)
		}
	}
	colors := []string{"#5ce1e6", "#f0a35e", "#7c9cff", "#5ecb8e", "#e68ab8", "#9b8cff", "#5ec9e6", "#e6c45e"}
	ci := 0
	for _, entry := range entries {
		uc, ok := upstreams[entry]
		if !ok || !uc.Display {
			continue
		}
		color := colors[ci%len(colors)]
		ci++
		mode := uc.Mode
		if mode == "" {
			mode = "ech"
		}
		desc := uc.Describe
		if desc == "" {
			desc = "Access " + uc.Host + " via ECH Proxy"
		}
		badge := "E"
		if len(entry) > 0 {
			badge = strings.ToUpper(entry[:1])
		}
		sb.WriteString(`<div class="card" data-entry="` + html.EscapeString(strings.ToLower(entry+" "+uc.Host+" "+desc)) + `"><a class="item" href="https://` + html.EscapeString(entry) + port + `/">`)
		sb.WriteString(`<div class="badge" style="background:` + color + `">` + html.EscapeString(badge) + `</div>`)
		sb.WriteString(`<div class="info"><div class="entry">` + html.EscapeString(entry) + `</div>`)
		sb.WriteString(`<div class="desc">` + html.EscapeString(desc) + `</div>`)
		sb.WriteString(`<div class="target">→ ` + html.EscapeString(uc.Host) + `</div></div>`)
		sb.WriteString(`<div class="mode">` + html.EscapeString(mode) + `</div>`)
		sb.WriteString(`</a></div>`)
	}
	return sb.String()
}
