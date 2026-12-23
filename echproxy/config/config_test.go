package config

import (
	"strings"
	"testing"
)

func TestTopLevelIPModeInheritanceAndNormalization(t *testing.T) {
	raw := []byte(`{
		"ip_mode": "V6",
		"upstreams": {
			"a.l.moonchan.xyz": {
				"host": "a.example.com"
			},
			"b.l.moonchan.xyz": {
				"host": "b.example.com",
				"ip_mode": "V4",
				"cookie_priority": "SEED"
			}
		}
	}`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.IPMode != "v6" {
		t.Errorf("cfg.IPMode = %q, want v6", cfg.IPMode)
	}
	if got := cfg.Upstreams["a.l.moonchan.xyz"].IPMode; got != "v6" {
		t.Errorf("entry a inherited IPMode = %q, want v6", got)
	}
	if got := cfg.Upstreams["b.l.moonchan.xyz"].IPMode; got != "v4" {
		t.Errorf("entry b overridden IPMode = %q, want v4", got)
	}
	if got := cfg.Upstreams["b.l.moonchan.xyz"].CookiePriority; got != "seed" {
		t.Errorf("entry b CookiePriority = %q, want seed", got)
	}
}

// TestResolveOriginalDomainLeavesIPModeEmpty 验证 issue #40：
// 原域名（PAC/443 方案）解析结果必须把 IPMode 留空，交给 resolveEffectiveIPMode
// 回退到全局 ip_mode，否则 -6 / -dual 对原域名请求永不生效。
func TestResolveOriginalDomainLeavesIPModeEmpty(t *testing.T) {
	uc, ok := Resolve(nil, "example.com")
	if !ok {
		t.Fatal("Resolve(example.com) = false, want true")
	}
	if uc.IPMode != "" {
		t.Errorf("original-domain Resolve IPMode = %q, want empty (global ip_mode fallback)", uc.IPMode)
	}
	if uc.Host != "example.com" || uc.Mode != "auto" {
		t.Errorf("unexpected original-domain config: %+v", uc)
	}
}

func TestPACNoSecondaryGlobalFailoverAndDirectBypass(t *testing.T) {
	pac := GeneratePACWithAllRules(
		nil,
		"127.0.0.1:8443",
		true,
		"127.0.0.1:7890",
		[]string{"pixiv.net"},
		[]string{"claude.ai", "accounts.google.com"},
		[]string{"windowsupdate.com", "icbc.com.cn"},
	)
	if !strings.Contains(pac, `var PROXY_STR = "PROXY 127.0.0.1:8443; DIRECT";`) {
		t.Fatalf("PROXY_STR must cut off secondary global proxy failover, got:\n%s", pac)
	}
	if strings.Contains(pac, `PROXY 127.0.0.1:8443; PROXY 127.0.0.1:7890`) {
		t.Fatalf("PROXY_STR must NEVER chain fallback proxy as secondary failover, got:\n%s", pac)
	}
	for _, want := range []string{
		`var FALLBACK_STR = "PROXY 127.0.0.1:7890; DIRECT";`,
		`var DIRECT_BYPASS_EXACT_HOSTS = {"icbc.com.cn":true,"windowsupdate.com":true};`,
		`var DIRECT_BYPASS_SUFFIX_RULES = [".icbc.com.cn",".windowsupdate.com"];`,
		`if (DIRECT_BYPASS_EXACT_HOSTS[host])`,
		`"claude.ai":true`,
	} {
		if !strings.Contains(pac, want) {
			t.Errorf("PAC missing %q:\n%s", want, pac)
		}
	}
}
