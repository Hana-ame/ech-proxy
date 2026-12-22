package main

import (
	"os/exec"
	"runtime"

	"github.com/Hana-ame/ech-proxy/echproxy"
)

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
