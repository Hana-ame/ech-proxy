package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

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
