package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	UserConfigFileName = "user_config.json"
	RouteCacheFileName = "route_cache.json"
)

// UserConfig 持久化存储在 <dataDir>/user_config.json 中的用户配置。
// 托盘菜单与本地 Web 控制面板的修改会实时落盘，重启自动恢复；
// 显式传入的命令行 Flag 优先级高于持久化配置。
type UserConfig struct {
	AllMode         *bool             `json:"all_mode,omitempty"`
	IPMode          string            `json:"ip_mode,omitempty"`
	FallbackProxy   string            `json:"fallback_proxy,omitempty"`
	ECHHTTP3        *bool             `json:"ech_http3,omitempty"`
	AdScriptEnabled *bool             `json:"ad_script_enabled,omitempty"`
	NoMITMDomains   []string          `json:"no_mitm_domains,omitempty"`
	DirectDomains   []string          `json:"direct_domains,omitempty"`
	BypassDomains   []string          `json:"bypass_domains,omitempty"`
	PinnedRoutes    map[string]string `json:"pinned_routes,omitempty"`
}

func UserConfigPath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	return filepath.Join(dataDir, UserConfigFileName)
}

func RouteCachePath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	return filepath.Join(dataDir, RouteCacheFileName)
}

// LoadUserConfig 读取 <dataDir>/user_config.json；文件不存在时返回零值配置与 nil 错误。
func LoadUserConfig(dataDir string) (*UserConfig, error) {
	p := UserConfigPath(dataDir)
	if p == "" {
		return &UserConfig{}, nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &UserConfig{}, nil
		}
		return &UserConfig{}, err
	}
	var cfg UserConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return &UserConfig{}, err
	}
	return &cfg, nil
}

// SaveUserConfig 原子写入 <dataDir>/user_config.json。
func SaveUserConfig(dataDir string, cfg *UserConfig) error {
	p := UserConfigPath(dataDir)
	if p == "" || cfg == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomicConfig(p, data)
}

// LoadRouteCacheFile 读取上次退出时保存的最优通道缓存。
func LoadRouteCacheFile(dataDir string) map[string]string {
	p := RouteCachePath(dataDir)
	if p == "" {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var out map[string]string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// SaveRouteCacheFile 将当前探测出的最优通道缓存原子写入磁盘。
func SaveRouteCacheFile(dataDir string, entries map[string]string) error {
	p := RouteCachePath(dataDir)
	if p == "" || len(entries) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomicConfig(p, data)
}

func writeFileAtomicConfig(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(path, data, 0600)
	}
	return nil
}
