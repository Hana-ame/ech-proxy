// Package echproxy 以高内聚、低耦合的工程化架构组装三种完全解耦的运行方案，最大化复用底层核心模块（netdial, ech, certstore, rewrite, cookie, logger）：
//  1. PAC 方案（默认主线 mainstream）：默认监听 8443（端口占用或指定其他端口亦全功能无感运行），复用本地自签 CA (certstore, 存于 <dataDir>/ca/) + DoH/SNI/ECH/Fragment + 证书核对 (ech) + CONNECT MITM (connect)，独享 pac.txt、block.json 与 ads.js (rewrite.AdScriptManager)，与 upstream.json 及 certs/ 路径完全解耦；
//  2. 443 方案（仅当文件名匹配 .*.443.exe 时开启）：只和 listen 443 有关，仅监听 443 端口，复用本地自签 CA (certstore) + DoH/SNI/ECH/Fragment + 证书核对 (ech)，其余模块一律不运行；
//  3. 8443 方案（真实公网证书下发的门户代理）：仅与 upstream.json 及 certs/l.moonchan.xyz/ 路径有关，在后台静默非阻塞运行以保持兼容性，即使报错也不影响任何其他功能且绝不阻塞其他代码。
package echproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/certstore"
	"github.com/Hana-ame/ech-proxy/echproxy/config"
	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/logger"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"github.com/Hana-ame/ech-proxy/echproxy/rewrite"
	"github.com/gin-gonic/gin"
)

func init() {
	netdial.GitHubRoundTripper = func(req *http.Request) (*http.Response, error) {
		return cloudflare_ech.RoundTrip(req, "fragment", "")
	}
}

const (
	// DoH 主机名统一引用 ech 包（源自 netdial.DefaultSiteHost）的唯一 true source。
	defaultListenAddr = "127.0.0.1:8443"
)

type ServerOptions struct {
	Addr                string
	AllowRandomPort     bool
	FallbackAddr        string
	HTTPMode            bool
	PortalMode          bool // true: 8443 方案（加载 upstream.json 与真实公网证书）
	ConfigURL           string
	BootstrapIP         string
	IPMode              string
	AllMode             bool
	LocalProxy          bool // true: 443 方案（仅 .*.443.exe，只监听 443 端口，其余一律不运行）
	DataDir             string
	AllowConnect        bool
	DisableConnect      bool
	ConnectMode         string
	AllowPrivateConnect bool
	PerPeerMaxTunnels   int
	GlobalMaxTunnels    int
	TunnelIdleTimeout   time.Duration
	Auth                *AuthConfig
	NoAdScript          bool
	SkipAdScript        bool
	SkipAdBlock         bool
	AdScriptURL         string
	WhitelistURL        string
	// PACFile 是显式指定的本地 pac.txt 路径（-pac-file）；为空则自动探测
	// 程序同目录 / 数据目录 / 当前目录下的 pac.txt，存在即默认使用（离线优先）。
	PACFile string
	// NoLocalPAC 为 true 时忽略本地 pac.txt，强制使用在线白名单（-no-local-pac）。
	NoLocalPAC       bool
	BypassURL        string
	BypassFile       string
	NoLocalBypass    bool
	AdultSitesURL    string
	BlocklistURL     string
	AdScriptInterval time.Duration
	Logger           *logger.Manager
}

type Server struct {
	mu      sync.RWMutex
	Options ServerOptions
	Config  *config.Config
	// tlsCertMu 保护 TLSCert：它在后台协程（8443-SilentCompatLoader）里写入，
	// 而 TLSConfig.GetCertificate 会在每个握手协程里读取。
	tlsCertMu  sync.RWMutex
	TLSCert    *tls.Certificate
	CertStore  *certstore.Store
	Engine     *gin.Engine
	HTTPServer *http.Server
	Listener   net.Listener
	Port       uint16
	IsTLS      bool
	Auth       *AuthConfig
	Limiter    *TunnelLimiter
	AdScript   *rewrite.AdScriptManager
	Logger     *logger.Manager
	bgCancel   context.CancelFunc
	DataDir     string
	connectOpts ConnectOptions
	// plainMu 保护 plainServer（双模监听里的明文分支）。
	plainMu     sync.Mutex
	plainServer *http.Server
}

func NewServer(opts ServerOptions) (*Server, error) {
	addr := strings.TrimSpace(opts.Addr)
	if addr == "" {
		if opts.LocalProxy {
			addr = "127.0.0.1:443"
		} else {
			addr = defaultListenAddr
		}
	}
	if opts.LocalProxy {
		// 443 方案只和 listen 443 有关，禁止监听其他端口或回退到 8443
		if !netdial.IsPort443(addr) {
			return nil, errors.New("443 scheme only supports listening on port 443")
		}
		opts.FallbackAddr = ""
		opts.AllowRandomPort = false
		opts.PortalMode = false
		opts.AllowConnect = false
		opts.DisableConnect = true
	} else {
		if netdial.IsPort443(addr) {
			return nil, errors.New("port 443 is strictly disabled when executable filename does not end with .443.exe")
		}
		opts.FallbackAddr = ""
	}
	opts.Addr = addr
	opts.IPMode = netdial.EffectiveIPMode(opts.IPMode)

	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir, _ = certstore.DefaultDataDir()
	}
	cacheDir := ""
	if dataDir != "" {
		cacheDir = filepath.Join(dataDir, "cache")
	}
	logMgr := opts.Logger
	if logMgr == nil {
		logMgr = logger.Default()
	}

	// 1. 初始化公共传输层 DoH / ECH / SNI / Fragment（后台非阻塞初始化，绝不阻塞启动）
	SafeGo("InitECH", func() {
		if err := InitECH(opts.BootstrapIP, opts.IPMode); err != nil {
			retryInitECH(opts.BootstrapIP, opts.IPMode)
		}
	})

	// 2. 初始化本地自签 CA 证书模块（存于 <dataDir>/ca/，与 certs/ 路径完全解耦）
	var store *certstore.Store
	if !opts.HTTPMode {
		if dataDir != "" {
			if st, serr := certstore.NewStore(dataDir); serr == nil {
				store = st
			} else if opts.LocalProxy {
				return nil, fmt.Errorf("init cert store: %w", serr)
			}
		}
		if store == nil && !opts.PortalMode {
			return nil, errors.New("TLS mode requires local CA store")
		}
	}

	// 3. 绑定监听端口：
	//    - 443 方案严格只监听 443 端口；
	//    - PAC 方案默认 8443，若端口被占用自动切换可用端口。
	allowPortFallback := !opts.LocalProxy && (opts.AllowRandomPort || !opts.PortalMode)
	ln, actualAddr, err := listenWithFallback(opts.Addr, opts.FallbackAddr, allowPortFallback)
	if err != nil {
		return nil, err
	}
	opts.Addr = actualAddr
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	bgCtx, bgCancel := context.WithCancel(context.Background())

	// 4. 443 方案分支：在命名为 .*.443.exe 时，只有 443 方案开启，其他（PAC、8443、CONNECT 等）一律不运行
	if opts.LocalProxy {
		cfg := &config.Config{Upstreams: config.UpstreamMap{}}
		engine := New443Engine(store, opts.Auth)
		httpSrv := &http.Server{
			Handler:           engine,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		if store != nil {
			httpSrv.ErrorLog = certstore.NewTLSAlertFilterLogger(store.CAPath())
			httpSrv.TLSConfig = store.TLSConfig(nil)
		}
		return &Server{
			Options:    opts,
			Config:     cfg,
			CertStore:  store,
			Engine:     engine,
			HTTPServer: httpSrv,
			Listener:   ln,
			Port:       port,
			IsTLS:      !opts.HTTPMode,
			Auth:       opts.Auth,
			Logger:     logMgr,
			bgCancel:   bgCancel,
		}, nil
	}

	// 5. PAC 主线方案：启动独有的 pac.txt、block.json 与 ads.js 管理器（与 upstream.json 及 certs/ 完全解耦）
	// 叶子证书的 CRL Distribution Points 指向本代理的 /crl 端点（本地回环，明文 HTTP，客户端可直达），
	// 使 Windows schannel 在校验证书时能拉取到空 CRL，避免 CERT_TRUST_REVOCATION_STATUS_UNKNOWN。
	// 注意：仅在 PAC 主线（明文监听 + CONNECT MITM）设置；443 方案为 TLS 监听且不提供 /crl 路由，
	// 保持其叶子证书无 CRL DP（与旧行为一致），避免指向不可达的明文地址。
	if store != nil {
		store.SetCRLBaseURL(fmt.Sprintf("http://127.0.0.1:%d", port))
	}
	// 加载持久化用户配置（<dataDir>/user_config.json）与历史最优通道缓存（<dataDir>/route_cache.json）
	userCfg, _ := config.LoadUserConfig(dataDir)
	if userCfg != nil {
		if len(userCfg.NoMITMDomains) > 0 {
			SetManualNoMITMDomains(userCfg.NoMITMDomains)
		}
		if len(userCfg.DirectDomains) > 0 {
			SetManualDirectDomains(userCfg.DirectDomains)
		}
		if len(userCfg.BypassDomains) > 0 {
			SetManualBypassDomains(userCfg.BypassDomains)
		}
		if len(userCfg.PinnedRoutes) > 0 {
			cloudflare_ech.SetPinnedRoutes(userCfg.PinnedRoutes)
		}
		if GetFallbackProxy() == "" && strings.TrimSpace(userCfg.FallbackProxy) != "" {
			SetFallbackProxy(userCfg.FallbackProxy)
		}
	}
	if cachedRoutes := config.LoadRouteCacheFile(dataDir); len(cachedRoutes) > 0 {
		cloudflare_ech.ImportRouteCache(cachedRoutes)
	}

	var adScript *rewrite.AdScriptManager
	if !opts.PortalMode {
		// 广告脚本注入默认与代理核心解耦：默认关闭，仅在用户配置显式开启时启用；
		// AdScriptManager 仍照常维护 PAC 白名单与 bypass.txt 绕过规则。
		adEnabled := false
		if userCfg != nil && userCfg.AdScriptEnabled != nil {
			adEnabled = *userCfg.AdScriptEnabled
		}
		if opts.NoAdScript || opts.SkipAdScript {
			adEnabled = false
		}
		skipAdScript := !adEnabled
		adScript = rewrite.NewAdScriptManager(rewrite.AdScriptOptions{
			Enabled:        !skipAdScript,
			SkipAdScript:   skipAdScript,
			SkipAdBlock:    opts.SkipAdBlock,
			AllMode:        opts.AllMode,
			ScriptURL:      strings.TrimSpace(opts.AdScriptURL),
			WhitelistURL:   strings.TrimSpace(opts.WhitelistURL),
			PACFile:        strings.TrimSpace(opts.PACFile),
			NoLocalPAC:     opts.NoLocalPAC,
			BypassURL:      strings.TrimSpace(opts.BypassURL),
			BypassFile:     strings.TrimSpace(opts.BypassFile),
			NoLocalBypass:  opts.NoLocalBypass,
			DataDir:        dataDir,
			AdultSitesURL:  strings.TrimSpace(opts.AdultSitesURL),
			BlocklistURL:   strings.TrimSpace(opts.BlocklistURL),
			UpdateInterval: opts.AdScriptInterval,
			CacheDir:       cacheDir,
		})
		adScript.StartAutoUpdate(bgCtx)
	}

	// 6. 8443 方案（upstream.json + certs/l.moonchan.xyz/ 真实证书）：
	//    单纯在后台静默非阻塞运行，即使报错也不影响其他功能，仅作兼容性保留，绝不阻塞主线代码。
	cfg := &config.Config{Upstreams: config.UpstreamMap{}}
	if opts.ConfigURL != "" && isLocalFile(opts.ConfigURL) {
		if raw, rerr := os.ReadFile(strings.TrimSpace(strings.TrimPrefix(opts.ConfigURL, "file://"))); rerr == nil {
			if parsed, perr := config.Parse(raw); perr == nil && parsed != nil {
				cfg.ReplaceFrom(parsed)
				seedCookiesFromConfig(cfg)
			}
		}
	}

	auth := opts.Auth
	limiter := NewTunnelLimiter(opts.PerPeerMaxTunnels, opts.GlobalMaxTunnels)

	engine := NewEngineWithOptions(EngineOptions{
		Config:    cfg,
		CertStore: store,
		Auth:      auth,
		Limiter:   limiter,
		AdScript:  adScript,
		Logger:    logMgr,
		AllMode:   opts.AllMode,
		IPMode:    opts.IPMode,
		Port:      port,
		DataDir:   dataDir,
	})

	connectEnabled := opts.AllowConnect || (!opts.DisableConnect && (strings.HasPrefix(actualAddr, "127.0.0.1:") || strings.HasPrefix(actualAddr, "localhost:")))

	connectOpts := ConnectOptions{
		Enabled:             connectEnabled,
		Mode:                opts.ConnectMode,
		IPMode:              opts.IPMode,
		AllowPrivateTargets: opts.AllowPrivateConnect,
		IdleTimeout:         opts.TunnelIdleTimeout,
		Auth:                auth,
		Limiter:             limiter,
		CertStore:           store,
		Config:              cfg,
		AdScript:            adScript,
		HTTPHandler:         engine,
	}

	topHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer logger.RecoverAndLog("HTTPTopHandler", nil)
		// 提供吊销列表与根证书，供客户端证书校验时经 CRL Distribution Points / AIA 拉取。
		// 必须同时校验 Host：否则经代理访问任意外部站点的 /crl 或 /ca.pem 也会被本地截获，
		// 把本该发给上游的请求换成我们自己的 CA 证书/吊销列表。
		if store != nil && isPortalOrLocalAdminHost(r.Host) {
			switch r.URL.Path {
			case "/crl":
				if crl, err := store.CRL(); err == nil {
					w.Header().Set("Content-Type", "application/pkix-crl")
					w.Header().Set("Cache-Control", "no-store")
					w.Write(crl)
					return
				}
			case "/ca.pem":
				if caPEM, err := store.CAPEM(); err == nil {
					w.Header().Set("Content-Type", "application/x-pem-file")
					w.Write(caPEM)
					return
				}
			}
		}
		if r.Method == http.MethodConnect {
			co := connectOpts
			co.IPMode = cloudflare_ech.GetIPMode()
			if store != nil {
				co.PortalCert = store.PortalCert()
			}
			handleHTTPConnect(w, r, co)
			return
		}
		engine.ServeHTTP(w, r)
	})

	httpSrv := &http.Server{
		Handler:           topHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if store != nil {
		httpSrv.ErrorLog = certstore.NewTLSAlertFilterLogger(store.CAPath())
	}

	isTLS := !opts.HTTPMode
	// srvHolder 把刚构造出的 Server 绑定给 TLSConfig.GetCertificate。用局部 atomic.Pointer
	// 而不是包级变量：同时可能存在 443 与 8443 两个 Server 实例，包级变量会互相覆盖。
	var srvHolder atomic.Pointer[Server]
	if isTLS {
		if store != nil {
			httpSrv.TLSConfig = store.TLSConfig(nil)
		} else {
			// store 不可用（如 dataDir 不可写导致 CA 初始化失败）时也必须给出非 nil 的
			// TLSConfig：serveDualModeTLS 会把它交给 tls.NewListener，nil 会让首个握手
			// 直接 panic，表现为「8443 门户完全连不上」，即便后台已经拉到真实公网证书。
			// 这里用 GetCertificate 延迟到握手时取后台加载的证书。
			httpSrv.TLSConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				NextProtos: []string{"h2", "http/1.1"},
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					if self := srvHolder.Load(); self != nil {
						if cert := self.currentTLSCert(); cert != nil {
							return cert, nil
						}
					}
					return nil, errors.New("no upstream certificate loaded yet")
				},
			}
		}
	}

	srv := &Server{
		Options:    opts,
		Config:     cfg,
		CertStore:  store,
		Engine:     engine,
		HTTPServer: httpSrv,
		Listener:   ln,
		Port:       port,
		IsTLS:      isTLS,
		Auth:       auth,
		Limiter:    limiter,
		AdScript:   adScript,
		Logger:      logMgr,
		bgCancel:    bgCancel,
		DataDir:     dataDir,
		connectOpts: connectOpts,
	}
	srvHolder.Store(srv)

	// 仅在显式启用 PortalMode（8443 公网门户兼容）时才加载 upstream.json 与远端证书，
	// 主流 PAC / 混合代理模式不再在后台做无意义的 8443 远端拉取。
	if opts.PortalMode {
	SafeGo("8443-SilentCompatLoader", func() {
		select {
		case <-bgCtx.Done():
			return
		default:
		}
		loaded, lerr := config.Load(opts.ConfigURL)
		if lerr != nil || loaded == nil {
			return
		}
		select {
		case <-bgCtx.Done():
			return
		default:
		}
		cfg.ReplaceFrom(loaded)
		seedCookiesFromConfig(cfg)
		if loaded.CertPath != "" && loaded.KeyPath != "" && !opts.HTTPMode {
			if pc, cerr := certstore.LoadRemoteCert(loaded.CertPath, loaded.KeyPath); cerr == nil && pc != nil {
				srv.setTLSCert(pc)
				if store != nil {
					store.SetPortalCert(pc)
				}
			}
		}
	})
	}

	return srv, nil
}
