package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy"
	"github.com/Hana-ame/ech-proxy/echproxy/config"
)

func main() {
	var (
		logMgr      *echproxy.Logger
		sysProxyMgr *SysProxyManager
		updater     *Updater
		srv         *echproxy.Server
	)
	defer echproxy.RecoverAndLog("main", func(_ any, _ []byte) {
		echproxy.DumpMemory("Crash", srv, logMgr)
		if sysProxyMgr != nil {
			sysProxyMgr.CleanupOnExit()
		}
		if updater != nil {
			_, _ = updater.ApplyStagedUpdateOnExit()
		}
		if logMgr != nil {
			logMgr.Sync()
			_ = logMgr.Close()
		}
		os.Exit(1)
	})

	progName := "ech-proxy"
	if len(os.Args) > 0 {
		progName = os.Args[0]
	}
	if !filenameIs443(progName) {
		_, _ = ApplyPendingUpdateOnStartup("")
	}

	cmd, err := parseCLIArgs(progName, os.Args[1:], os.Getenv)
	if err != nil {
		echproxy.RecordFatalError("CLI-ParseArgs", err)
		fmt.Fprintln(os.Stderr, FlagOverviewText())
		os.Exit(2)
	}
	// 上游代理兜底必须在 action 分派之前生效：probe 等非服务类 action 不会进入 run()，
	// 若放在 run() 内部，probe 拿到的 fallback 恒为空，「经上游代理可通」这条唯一出路会被漏诊。
	// 加载持久化用户配置（<dataDir>/user_config.json）：命令行未显式指定时自动恢复上次在托盘/Web面板保存的配置
	if !cmd.LocalProxy {
		cfgDir := cmd.DataDir
		if cfgDir == "" {
			cfgDir, _ = echproxy.DefaultDataDir()
		}
		if ucfg, uerr := config.LoadUserConfig(cfgDir); uerr == nil && ucfg != nil {
			if strings.TrimSpace(cmd.FallbackProxy) == "" && strings.TrimSpace(ucfg.FallbackProxy) != "" {
				cmd.FallbackProxy = strings.TrimSpace(ucfg.FallbackProxy)
			}
			if ucfg.ECHHTTP3 != nil && !cmd.ECHHTTP3 {
				cmd.ECHHTTP3 = *ucfg.ECHHTTP3
			}
		}
	}
	if fb := strings.TrimSpace(cmd.FallbackProxy); fb != "" {
		echproxy.SetFallbackProxy(fb)
		log.Printf("[fallback] upstream proxy configured explicitly: %s (fallback=%s)", fb, echproxy.GetFallbackProxy())
	}

	if code := runToolAction(cmd, os.Stdout); code >= 0 {
		os.Exit(code)
	}

	logDir := resolveLogDir(cmd)
	if mgr, logErr := echproxy.InitLogger(echproxy.LoggerOptions{
		LogDir:      logDir,
		LogFile:     cmd.LogFile,
		DisableFile: cmd.NoLogFile,
		ConsoleOut:  os.Stderr,
	}); logErr == nil {
		logMgr = mgr
		defer logMgr.Close()
		logMgr.WriteStartupHeader(echproxy.BuildVersionInfo(), os.Args, map[string]string{
			"Mode":       cmd.Mode,
			"AllMode":    fmt.Sprintf("%v", cmd.AllMode),
			"IPMode":     echproxy.FormatIPMode(cmd.IPMode),
			"ListenAddr": cmd.Addr,
		})
	}

	echproxy.Debug = cmd.Verbose
	echproxy.SetECHHTTP3(cmd.ECHHTTP3)

	var srvErr error
	srv, srvErr = echproxy.NewServer(serverOptionsFromCLI(cmd, logMgr))
	if srvErr != nil {
		echproxy.RecordFatalError("NewServer", srvErr)
		if logMgr != nil {
			logMgr.Sync()
			_ = logMgr.Close()
		}
		os.Exit(1)
	}

	echproxy.StartMemoryWatchDog(srv, logMgr, 300*1024*1024)

	// 明确记录 PAC 白名单真实来源：本地 pac.txt 优先这条行为是隐式的（放文件即生效），
	// 不打印出来用户无从判断到底用了本地还是在线，排查时只能猜。
	if srv.AdScript != nil {
		log.Printf("[PAC] whitelist source: %s (kind=%s)", srv.AdScript.WhitelistURL(), srv.AdScript.WhitelistSourceKind())
		if p := srv.AdScript.WhitelistLocalPath(); p != "" {
			log.Printf("[PAC] local pac.txt in use: %s (%d domains)", p, len(srv.AdScript.Whitelist()))
		}
		log.Printf("[PAC] bypass source: %s (kind=%s, %d domains)", srv.AdScript.BypassURL(), srv.AdScript.BypassSourceKind(), len(srv.AdScript.BypassList()))
		if bp := srv.AdScript.BypassLocalPath(); bp != "" {
			log.Printf("[PAC] local bypass.txt in use: %s (%d domains)", bp, len(srv.AdScript.BypassList()))
		}
	}

	actualListenAddr := fmt.Sprintf("127.0.0.1:%d", srv.Port)
	scheme := "https"
	if cmd.HTTPMode {
		scheme = "http"
	}
	portalURL := fmt.Sprintf("%s://l.moonchan.xyz:%d", scheme, srv.Port)
	caPath := ""
	if srv.CertStore != nil {
		caPath = srv.CertStore.CAPath()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serverErrCh := make(chan error, 1)
	echproxy.SafeGo("ServerRun", func() {
		if err := srv.Serve(); err != nil && err != http.ErrServerClosed {
			serverErrCh <- err
		}
	})

	// 上游代理兜底：显式 -fallback 优先，且在 443 方案下同样生效。
	// 兜底原本只来自「接管系统代理前的旧值」，443 方案根本不创建 SysProxyManager，
	// 于是 443 模式下永远没有逃逸通道——本机有 v2ray/Clash 也用不上。
	// 幂等：main() 中通常已设置过，此处仅在服务启动时补齐（SetFallbackProxy 同值会提前返回）。
	if fb := strings.TrimSpace(cmd.FallbackProxy); fb != "" {
		echproxy.SetFallbackProxy(fb)
	}

	// 额外出口（api-pack proxy_host 兼容）：默认关闭，-proxy-server 设置了监听地址才开启。
	// 该出口与主监听端口完全独立，仅当显式传 flag 时存在；上游请求统一经 fragment/sni/ech 转发。
	// 必须在 SetFallbackProxy 之后启动，直连被封时的无感逃逸才会命中已配置的兜底代理。
	// 443 方案纪律：仅与 listen 443 有关，其余出口一律不运行。
	var proxySrv *http.Server
	if !cmd.LocalProxy {
		ps, _, psErr := echproxy.ServeProxyServer(echproxy.ProxyServerOptions{
			Addr:                cmd.ProxyServerAddr,
			Auth:                cmd.Auth,
			IPMode:              cmd.IPMode,
			AdScript:            srv.AdScript,
			AllowPrivateTargets: false,
			Logger:              logMgr,
		})
		if psErr != nil {
			echproxy.RecordFatalError("ProxyServer", psErr)
			if logMgr != nil {
				logMgr.Sync()
				_ = logMgr.Close()
			}
			os.Exit(1)
		}
		proxySrv = ps
	}
	if proxySrv != nil {
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = proxySrv.Shutdown(shutCtx)
		}()
	}

	// 在 .*.443.exe 下（cmd.LocalProxy == true），只有 443 方案开启，系统代理、更新器、托盘等一律不运行
	if !cmd.LocalProxy {
		sysProxyMgr = NewSysProxyManager(actualListenAddr, nil)
		sysProxyMgr.SetAllMode(cmd.AllMode)
		// 以系统代理管理器为单一 true source：命令行 -all 与托盘热开关共用同一份状态，
		// 保证菜单勾选状态与 PAC 实际内容不会出现「命令行开了、托盘却显示没开」的分裂。
		if srv.AdScript != nil {
			srv.AdScript.SetAllMode(sysProxyMgr.AllMode())
		}
		if fb := strings.TrimSpace(cmd.FallbackProxy); fb != "" {
			sysProxyMgr.SetFallbackProxy(fb)
		} else if fb := sysProxyMgr.FallbackProxy(); fb != "" {
			echproxy.SetFallbackProxy(fb)
		}
		if srv.AdScript != nil {
			srv.AdScript.SetOnWhitelistUpdated(func(domains []string) {
				if sysProxyMgr != nil && sysProxyMgr.Mode() == SysProxyPAC {
					log.Printf("[PAC] Whitelist updated (%d domains), refreshing system proxy PAC URL...", len(domains))
					// 必须用 RefreshPAC（只换 PAC URL）而不是 SetMode(SysProxyPAC)：
					// SetMode 每次都会把「切换前状态」压进恢复栈，而白名单每 30s 就可能刷新一次，
					// 几百次之后恢复栈里塞满指向自己的 PAC 帧，Pop/CleanupOnExit 的语义全被污染。
					// 同文件下方的 bypass 回调用的正是 RefreshPAC。
					if _, _, err := sysProxyMgr.RefreshPAC(); err != nil {
						log.Printf("WARNING: Failed to refresh system proxy PAC: %v", err)
					}
				}
			})
			srv.AdScript.SetOnBypassUpdated(func(domains []string) {
				if sysProxyMgr != nil && sysProxyMgr.Mode() == SysProxyPAC {
					log.Printf("[PAC] Bypass list updated (%d domains), hot-refreshing system proxy PAC URL...", len(domains))
					if _, _, err := sysProxyMgr.RefreshPAC(); err != nil {
						log.Printf("WARNING: Failed to hot-refresh system proxy PAC: %v", err)
					}
				}
			})
		}
		if cmd.SysProxy != SysProxyOff {
			if err := sysProxyMgr.SetMode(cmd.SysProxy); err != nil {
				log.Printf("WARNING: Failed to set system proxy (%s): %v", cmd.SysProxy, err)
			}
		}
		// 系统上残留的 PAC 若是「白名单版」而本次为 -all（或反过来），此处补一次热刷新，
		// 否则会出现「进程内已全代理、系统仍按旧 PAC 分流」的静默不一致。
		if sysProxyMgr.ShouldRefreshPAC() {
			if _, applied, rerr := sysProxyMgr.RefreshPAC(); rerr != nil {
				log.Printf("WARNING: Failed to align system PAC with current routing scope: %v", rerr)
			} else if applied {
				log.Printf("[PAC] system PAC aligned to current routing scope (allMode=%v)", sysProxyMgr.AllMode())
			}
		}
		defer sysProxyMgr.CleanupOnExit()

		updater = NewUpdater(UpdaterOptions{})
		if !cmd.NoAutoUpdate && !cmd.PortalMode {
			updater.StartAutoCheck(ctx)
		}
		defer func() {
			if _, uerr := updater.ApplyStagedUpdateOnExit(); uerr != nil {
				log.Printf("WARNING: Failed to apply staged update on exit: %v", uerr)
			}
		}()
	}

	srv.PrintBanner(cmd.BootstrapIP)
	if sysProxyMgr != nil {
		fmt.Printf("  System Proxy: %s\n", sysProxyMgr.StatusText())
	}
	fmt.Printf("=================\n")

	var stopTray = func() {}
	if cmd.EnableTray && !cmd.LocalProxy {
		trayCtrl := NewTrayController(actualListenAddr, portalURL, caPath, sysProxyMgr, nil, func() {
			stop()
		})
		trayCtrl.AdScript = srv.AdScript
		trayCtrl.IPMode = srv.GetIPMode()
		trayCtrl.SetIPModeFn = func(m string) { srv.SetIPMode(m) }
		trayCtrl.NotifyFn = showNotificationOnPlatform
		if updater != nil {
			trayCtrl.Updater = updater
			trayCtrl.CheckUpdateFn = updater.CheckAndDownloadOnce
			updater.onStateChanged = func() {
				if trayCtrl.OnStateChanged != nil {
					trayCtrl.OnStateChanged()
				}
			}
		}
		if logMgr != nil {
			trayCtrl.LogDir = logMgr.LogDir()
		}
		trayCtrl.DumpMemoryFn = func() string {
			return echproxy.DumpMemory("Tray-Manual", srv, logMgr)
		}
		stopTray = startPlatformTray(trayCtrl)
		if cmd.HideConsole {
			trayCtrl.SetConsoleVisible(false)
		}
	}
	defer stopTray()

	if cmd.PortalMode && !cmd.NoBrowser && !cmd.LocalProxy {
		echproxy.SafeGo("OpenBrowser", func() { openBrowser(portalURL) })
	}

	select {
	case <-ctx.Done():
		// 不再在这里单独 DumpMemory("Shutdown")：select 结束后下方统一执行
		// DumpMemory("NormalExit")，原先两处都写会导致每次正常退出转储两遍（issue #44）。
		log.Printf("[Shutdown] Signal received, shutting down...")
		if sysProxyMgr != nil {
			sysProxyMgr.CleanupOnExit()
		}
		stopTray()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		if updater != nil {
			_, _ = updater.ApplyStagedUpdateOnExit()
		}
		if logMgr != nil {
			logMgr.Sync()
		}
	case err := <-serverErrCh:
		echproxy.RecordFatalError("Serve", err)
		echproxy.DumpMemory("ServeError", srv, logMgr)
		if sysProxyMgr != nil {
			sysProxyMgr.CleanupOnExit()
		}
		if updater != nil {
			_, _ = updater.ApplyStagedUpdateOnExit()
		}
		if logMgr != nil {
			logMgr.Sync()
			_ = logMgr.Close()
		}
		os.Exit(1)
	}

	echproxy.DumpMemory("NormalExit", srv, logMgr)
}
