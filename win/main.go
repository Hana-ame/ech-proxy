package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy"
)

func runToolAction(cmd CLICommand, out io.Writer) int {
	switch cmd.Action {
	case "help":
		fmt.Fprint(out, FlagOverviewText())
		return 0
	case "version":
		fmt.Fprintf(out, "ech-proxy %s\n", echproxy.BuildVersionInfo())
		return 0
	case "update":
		upd := NewUpdater(UpdaterOptions{})
		staged, err := upd.CheckAndDownloadOnce()
		if err != nil {
			fmt.Fprintf(out, "ERROR: update check failed: %v\n", err)
			return 1
		}
		if staged {
			fmt.Fprintf(out, "Update downloaded and verified (%s -> %s); will replace on exit.\n", upd.AssetName(), upd.StagedPath())
			_, _ = upd.ApplyStagedUpdateOnExit()
		} else {
			fmt.Fprintf(out, "Already up to date (%s).\n", upd.AssetName())
		}
		return 0
	case "check":
		src := cmd.ConfigURL
		if src == "" {
			src = echproxy.DefaultUpstreamConfigURL
		}
		buf, err := echproxy.FetchBytes(src)
		if err != nil {
			fmt.Fprintf(out, "ERROR: cannot load config %q: %v\n", src, err)
			return 2
		}
		issues, err := echproxy.ValidateConfig(buf)
		if err != nil {
			fmt.Fprintf(out, "ERROR: invalid JSON in %q: %v\n", src, err)
			return 1
		}
		cfg, _ := echproxy.ParseConfig(buf)
		entryCount := 0
		if cfg != nil {
			entryCount = len(cfg.Upstreams)
		}
		fmt.Fprintf(out, "Config: %s\nEntries: %d\n%s\n", src, entryCount, echproxy.FormatConfigIssues(issues))
		if echproxy.ConfigHasErrors(issues) {
			return 1
		}
		return 0
	case "probe":
		return runTransportProbe(cmd, out)
	case "diag":
		return runDiag(cmd, out)
	case "hosts-print":
		cfg, _ := echproxy.LoadConfig(cmd.ConfigURL)
		fmt.Fprint(out, echproxy.GenerateHostsBlock(cfg, "127.0.0.1"))
		return 0
	case "hosts-apply":
		cfg, _ := echproxy.LoadConfig(cmd.ConfigURL)
		targetPath := cmd.HostsFile
		if targetPath == "" {
			targetPath = echproxy.DefaultSystemHostsPath()
		}
		if err := echproxy.ApplyHostsBlock(targetPath, "127.0.0.1", cfg); err != nil {
			fmt.Fprintf(out, "ERROR: failed to update %s: %v\n", targetPath, err)
			return 1
		}
		fmt.Fprintf(out, "Successfully updated managed hosts block in %s\n", targetPath)
		return 0
	case "hosts-clean":
		targetPath := cmd.HostsFile
		if targetPath == "" {
			targetPath = echproxy.DefaultSystemHostsPath()
		}
		if err := echproxy.RemoveHostsBlock(targetPath); err != nil {
			fmt.Fprintf(out, "ERROR: failed to clean %s: %v\n", targetPath, err)
			return 1
		}
		fmt.Fprintf(out, "Successfully removed ech-proxy managed block from %s\n", targetPath)
		return 0
	case "ca-status", "ca-export", "ca-install", "ca-uninstall":
		dataDir := cmd.DataDir
		if dataDir == "" {
			dataDir, _ = echproxy.DefaultDataDir()
		}
		if cmd.Action == "ca-uninstall" {
			if err := uninstallCAOnPlatform(filepath.Join(dataDir, "ca", "ca.pem")); err != nil {
				fmt.Fprintf(out, "ERROR: %v\n", err)
				return 1
			}
			fmt.Fprintf(out, "Successfully uninstalled local CA certificate from Root store\n")
			return 0
		}
		st, err := echproxy.NewCertStore(dataDir)
		if err != nil {
			fmt.Fprintf(out, "ERROR: initialize CA store in %q: %v\n", dataDir, err)
			return 1
		}
		if cmd.Action == "ca-install" {
			if err := installCAOnPlatform(st.CAPath()); err != nil {
				fmt.Fprintf(out, "ERROR: %v\n", err)
				return 1
			}
			fmt.Fprintf(out, "Successfully installed local CA certificate: %s\n", st.CAPath())
			return 0
		}
		if cmd.Action == "ca-export" && cmd.CAExportPath != "" {
			pemBytes, err := st.CAPEM()
			if err != nil {
				fmt.Fprintf(out, "ERROR: export CA: %v\n", err)
				return 1
			}
			if err := os.WriteFile(cmd.CAExportPath, pemBytes, 0o644); err != nil {
				fmt.Fprintf(out, "ERROR: write CA to %q: %v\n", cmd.CAExportPath, err)
				return 1
			}
			fmt.Fprintf(out, "CA certificate exported to %s\n", cmd.CAExportPath)
			return 0
		}
		fmt.Fprintf(out, "CA Path: %s\nValid Until: %s\n", st.CAPath(), st.CAValidUntil().Format("2006-01-02"))
		return 0
	case "pac":
		var wl []string
		src := echproxy.ResolveWhitelistSource(echproxy.WhitelistSourceOptions{
			ExplicitURL:  strings.TrimSpace(cmd.WhitelistURL),
			ExplicitPath: strings.TrimSpace(cmd.PACFile),
			DataDir:      resolveDataDir(cmd),
			DisableLocal: cmd.NoLocalPAC,
		})
		// 这些是 PAC 脚本的前置注释，必须是 JS 行注释 //：PAC 内容最终被浏览器当
		// JavaScript 解析，用 # 会直接抛语法错误（整份 PAC 失效）。
		for _, w := range src.Warnings {
			fmt.Fprintf(out, "// warning: %s\n", w)
		}
		fmt.Fprintf(out, "// whitelist source: %s (%s)\n", src.URL, src.Kind)
		if raw, err := echproxy.FetchBytes(src.URL); err == nil {
			wl, _ = echproxy.ParseDomainList(raw)
		} else {
			fmt.Fprintf(out, "// warning: fetch whitelist failed: %v\n", err)
		}
		var bp []string
		bypassSrc := echproxy.ResolveBypassSource(echproxy.WhitelistSourceOptions{
			ExplicitURL:  strings.TrimSpace(cmd.BypassURL),
			ExplicitPath: strings.TrimSpace(cmd.BypassFile),
			DataDir:      resolveDataDir(cmd),
			DisableLocal: cmd.NoLocalBypass,
		})
		for _, w := range bypassSrc.Warnings {
			fmt.Fprintf(out, "// warning: %s\n", w)
		}
		fmt.Fprintf(out, "// bypass source: %s (%s)\n", bypassSrc.URL, bypassSrc.Kind)
		if raw, err := echproxy.FetchBytes(bypassSrc.URL); err == nil {
			bp, _ = echproxy.ParseDomainList(raw)
		} else {
			fmt.Fprintf(out, "// warning: fetch bypass list failed: %v\n", err)
		}
		fmt.Fprint(out, echproxy.GeneratePACWithAllRules(nil, cmd.Addr, cmd.AllMode, cmd.FallbackProxy, wl, echproxy.MergeWithForeignSensitiveBypass(bp), echproxy.DefaultDirectBypassDomains()))
		return 0
	case "sysproxy-pac":
		mgr := NewSysProxyManager(cmd.Addr, nil)
		mgr.SetAllMode(cmd.AllMode)
		if err := mgr.SetMode(SysProxyPAC); err != nil {
			fmt.Fprintf(out, "ERROR: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "System proxy set to PAC mode: %s\n", mgr.PACURL())
		return 0
	case "sysproxy-global":
		mgr := NewSysProxyManager(cmd.Addr, nil)
		if err := mgr.SetMode(SysProxyGlobal); err != nil {
			fmt.Fprintf(out, "ERROR: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "System proxy set to Global mode: %s\n", NormalizeLoopbackHostPort(cmd.Addr))
		return 0
	case "sysproxy-clear":
		mgr := NewSysProxyManager(cmd.Addr, nil)
		if err := mgr.SetMode(SysProxyOff); err != nil {
			fmt.Fprintf(out, "ERROR: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "System proxy cleared (Direct mode)\n")
		return 0
	case "sysproxy-status":
		mgr := NewSysProxyManager(cmd.Addr, nil)
		fmt.Fprintf(out, "%s\n", mgr.StatusText())
		return 0
	case "autostart":
		if !AutoStartSupported() {
			fmt.Fprintf(out, "ERROR: 当前操作系统不支持开机自启动\n")
			return 1
		}
		if err := SetAutoStart(true); err != nil {
			fmt.Fprintf(out, "ERROR: 启用开机自启动失败: %v\n", err)
			return 1
		}
		cmdLine, _ := AutoStartCommand()
		fmt.Fprintf(out, "已启用开机自启动: %s\n", cmdLine)
		return 0
	case "autostart-off":
		if !AutoStartSupported() {
			fmt.Fprintf(out, "ERROR: 当前操作系统不支持开机自启动\n")
			return 1
		}
		if err := SetAutoStart(false); err != nil {
			fmt.Fprintf(out, "ERROR: 禁用开机自启动失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "已禁用开机自启动\n")
		return 0
	case "autostart-status":
		if !AutoStartSupported() {
			fmt.Fprintf(out, "ERROR: 当前操作系统不支持开机自启动\n")
			return 1
		}
		enabled := AutoStartEnabled()
		cmdLine, _ := AutoStartCommand()
		if enabled {
			if cur, err := autostartReadValue(); err == nil && strings.TrimSpace(cur) != "" {
				cmdLine = cur
			}
			fmt.Fprintf(out, "开机自启动: 已启用\n命令行: %s\n", cmdLine)
		} else {
			fmt.Fprintf(out, "开机自启动: 未启用\n预计命令行: %s\n", cmdLine)
		}
		return 0
	case "logs-path":
		dir := resolveLogDir(cmd)
		logFile := cmd.LogFile
		if logFile == "" {
			logFile = filepath.Join(dir, "ech-proxy.log")
		}
		fmt.Fprintf(out, "Log Dir:    %s\nLog File:   %s\nCrash File: %s\n", dir, logFile, filepath.Join(dir, "crash-latest.log"))
		return 0
	case "logs-tail":
		dir := resolveLogDir(cmd)
		logFile := cmd.LogFile
		if logFile == "" {
			logFile = filepath.Join(dir, "ech-proxy.log")
		}
		data, err := os.ReadFile(logFile)
		if err != nil {
			fmt.Fprintf(out, "ERROR: cannot read log file %s: %v\n", logFile, err)
			return 1
		}
		lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
		if len(lines) > 100 {
			lines = lines[len(lines)-100:]
		}
		fmt.Fprintln(out, strings.Join(lines, "\n"))
		return 0
	case "logs-crash":
		dir := resolveLogDir(cmd)
		data, err := os.ReadFile(filepath.Join(dir, "crash-latest.log"))
		if err != nil {
			fmt.Fprintf(out, "No crash log found\n")
			return 0
		}
		fmt.Fprint(out, string(data))
		return 0
	case "logs-clean":
		dir := resolveLogDir(cmd)
		if err := echproxy.CleanLogs(dir); err != nil {
			fmt.Fprintf(out, "ERROR: failed to clean logs: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "Cleaned log files in %s\n", dir)
		return 0
	}
	return -1
}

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
	srv, srvErr = echproxy.NewServer(echproxy.ServerOptions{
		Addr:             cmd.Addr,
		FallbackAddr:     cmd.FallbackAddr,
		HTTPMode:         cmd.HTTPMode,
		PortalMode:       cmd.PortalMode,
		ConfigURL:        cmd.ConfigURL,
		BootstrapIP:      cmd.BootstrapIP,
		IPMode:           cmd.IPMode,
		AllMode:          cmd.AllMode,
		LocalProxy:       cmd.LocalProxy,
		DataDir:          cmd.DataDir,
		AllowConnect:     cmd.AllowConnect,
		ConnectMode:      cmd.ConnectMode,
		Auth:             cmd.Auth,
		NoAdScript:       cmd.SkipAdScript,
		SkipAdScript:     cmd.SkipAdScript,
		SkipAdBlock:      cmd.SkipAdBlock,
		AdScriptURL:      cmd.AdScriptURL,
		WhitelistURL:     cmd.WhitelistURL,
		PACFile:          cmd.PACFile,
		NoLocalPAC:       cmd.NoLocalPAC,
		BypassURL:        cmd.BypassURL,
		BypassFile:       cmd.BypassFile,
		NoLocalBypass:    cmd.NoLocalBypass,
		AdultSitesURL:    cmd.AdultSitesURL,
		BlocklistURL:     cmd.BlocklistURL,
		AdScriptInterval: cmd.AdScriptInterval,
		Logger:           logMgr,
	})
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

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err == nil {
		echproxy.SafeGo("WaitBrowser", func() { _ = cmd.Wait() })
	}
}

// probeDefaultModes 是 runTransportProbe 未指定 -transport 时逐个尝试的通道顺序：
// 非 ECH 通道优先，ECH 通道最后（与线上 auto 的 SNI 阶段先于 ECH 阶段一致；
// 带 0xfe0d ECH 扩展的连接可能触发短暂 RST 连坐，排在前面会污染后续诊断）。
var probeDefaultModes = []string{"direct", "fragment", "sni-front", "sni-none", "ech-cf", "ech-self"}
