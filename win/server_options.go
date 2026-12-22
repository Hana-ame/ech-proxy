package main

import "github.com/Hana-ame/ech-proxy/echproxy"

// serverOptionsFromCLI 把解析后的 CLICommand 映射为 echproxy.ServerOptions。
// 集中维护 flag → 服务端选项的一一对应关系，避免 main() 被大段结构体字面量淹没。
func serverOptionsFromCLI(cmd CLICommand, logMgr *echproxy.Logger) echproxy.ServerOptions {
	return echproxy.ServerOptions{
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
	}
}