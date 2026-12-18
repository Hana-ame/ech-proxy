package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	autoStartRegPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	autoStartValueName = "ech-proxy"
)

var (
	errAutoStartUnsupported = errors.New("autostart is not supported on this OS")

	autostartSupported   = false
	autostartReadValue   func() (string, error)
	autostartWriteValue  func(val string) error
	autostartDeleteValue func() error

	autostartExecutable   = os.Executable
	autostartFallbackArg0 = func() string {
		if len(os.Args) > 0 {
			return os.Args[0]
		}
		return ""
	}
)

// buildAutoStartCommand 构造写入 Windows Run 项的命令行：
// 对可执行文件绝对路径加双引号（安全处理空格路径），并追加 -no-browser 避免开机自动弹出浏览器。
func buildAutoStartCommand(exePath string) (string, error) {
	cleaned := strings.TrimSpace(exePath)
	cleaned = strings.Trim(cleaned, `"`)
	if cleaned == "" {
		return "", errors.New("autostart executable path is empty")
	}
	if abs, err := filepath.Abs(cleaned); err == nil && abs != "" {
		cleaned = abs
	}
	cleaned = strings.ReplaceAll(cleaned, `"`, "")
	return fmt.Sprintf(`"%s" -no-browser`, cleaned), nil
}

// AutoStartCommand 返回启用开机自启动时将写入注册表的命令行。
func AutoStartCommand() (string, error) {
	var exe string
	if autostartExecutable != nil {
		if p, err := autostartExecutable(); err == nil && strings.TrimSpace(p) != "" {
			exe = p
		}
	}
	if strings.TrimSpace(exe) == "" && autostartFallbackArg0 != nil {
		exe = autostartFallbackArg0()
	}
	return buildAutoStartCommand(exe)
}

// AutoStartSupported 返回当前平台是否支持开机自启动。
func AutoStartSupported() bool {
	return autostartSupported
}

// AutoStartEnabled 读取当前用户的开机自启动状态；值非空视为已启用，非 Windows 恒返回 false。
func AutoStartEnabled() bool {
	if !autostartSupported || autostartReadValue == nil {
		return false
	}
	val, err := autostartReadValue()
	if err != nil {
		return false
	}
	return strings.TrimSpace(val) != ""
}

// SetAutoStart 启用或禁用当前用户的开机自启动。
func SetAutoStart(enabled bool) error {
	if !autostartSupported {
		return errAutoStartUnsupported
	}
	if enabled {
		if autostartWriteValue == nil {
			return errAutoStartUnsupported
		}
		cmd, err := AutoStartCommand()
		if err != nil {
			return err
		}
		return autostartWriteValue(cmd)
	}
	if autostartDeleteValue == nil {
		return errAutoStartUnsupported
	}
	return autostartDeleteValue()
}
