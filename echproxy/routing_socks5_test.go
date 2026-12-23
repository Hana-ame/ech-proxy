package echproxy

import (
	"errors"
	"testing"

	"github.com/Hana-ame/ech-proxy/echproxy/config"
	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
)

func TestDecideRoutePriorityChain(t *testing.T) {
	defer func() {
		SetManualDirectDomains(nil)
		SetManualBypassDomains(nil)
		SetManualNoMITMDomains(nil)
		ClearAllAutoNoMITM()
		SetFallbackProxy("")
	}()

	SetFallbackProxy("http://127.0.0.1:7897")
	SetManualDirectDomains([]string{"bank.example.cn"})
	SetManualBypassDomains([]string{"openai.com", "bank.example.cn"})
	SetManualNoMITMDomains([]string{"discord.com"})

	// 1. Direct 优先级高于 Fallback
	if dec := DecideRoute("sub.bank.example.cn", nil, true, false); dec.Action != RouteDirect {
		t.Fatalf("expected Direct for sub.bank.example.cn, got %+v", dec)
	}
	// 2. Fallback 优先级高于 NoMITM 与 MITM
	if dec := DecideRoute("api.openai.com", nil, true, true); dec.Action != RouteFallback {
		t.Fatalf("expected Fallback for api.openai.com, got %+v", dec)
	}
	// 3. 手动 NoMITM 命中
	if dec := DecideRoute("cdn.discord.com", nil, true, false); dec.Action != RouteNoMITMFragment {
		t.Fatalf("expected NoMITMFragment for cdn.discord.com, got %+v", dec)
	}
	// 4. Cert Pinning 自动自愈命中
	RecordAutoNoMITM("pinned.example.org", "remote error: tls: unknown certificate")
	if dec := DecideRoute("pinned.example.org", nil, true, false); dec.Action != RouteNoMITMFragment || !dec.AutoHealed {
		t.Fatalf("expected auto-healed NoMITMFragment for pinned.example.org, got %+v", dec)
	}
	// 5. 强制免 MITM 模式（如 Android 无证书模式）
	if dec := DecideRoute("normal.example.org", nil, true, true); dec.Action != RouteNoMITMFragment {
		t.Fatalf("expected NoMITMFragment when forceNoMITM=true, got %+v", dec)
	}
	// 6. 常规全代理走 MITM
	if dec := DecideRoute("normal.example.org", nil, true, false); dec.Action != RouteMITMProxy {
		t.Fatalf("expected MITMProxy for normal.example.org, got %+v", dec)
	}
}

func TestIsClientCertRejectionError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{errors.New("remote error: tls: unknown certificate"), true},
		{errors.New("remote error: tls: bad certificate"), true},
		{errors.New("remote error: tls: unknown certificate authority"), true},
		{errors.New("EOF"), false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := IsClientCertRejectionError(tc.err); got != tc.want {
			t.Fatalf("IsClientCertRejectionError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestUserConfigAndRouteCachePersistence(t *testing.T) {
	dir := t.TempDir()
	allMode := false
	h3 := true
	ad := false
	in := &config.UserConfig{
		AllMode:         &allMode,
		IPMode:          "dual",
		FallbackProxy:   "socks5://127.0.0.1:10808",
		ECHHTTP3:        &h3,
		AdScriptEnabled: &ad,
		NoMITMDomains:   []string{"discord.com"},
		DirectDomains:   []string{"icbc.com.cn"},
		BypassDomains:   []string{"openai.com"},
		PinnedRoutes:    map[string]string{"nyaa.si": "fragment"},
	}
	if err := config.SaveUserConfig(dir, in); err != nil {
		t.Fatalf("SaveUserConfig failed: %v", err)
	}
	out, err := config.LoadUserConfig(dir)
	if err != nil {
		t.Fatalf("LoadUserConfig failed: %v", err)
	}
	if out.FallbackProxy != in.FallbackProxy || out.IPMode != "dual" || out.PinnedRoutes["nyaa.si"] != "fragment" {
		t.Fatalf("unexpected loaded UserConfig: %+v", out)
	}

	cloudflare_ech.ClearAllCachedRoutes()
	cloudflare_ech.ImportRouteCache(map[string]string{"example.com": "ech-self"})
	if m, ok := cloudflare_ech.GetCachedRoute("example.com"); !ok || m != "ech-self" {
		t.Fatalf("expected cached ech-self for example.com, got %q (%v)", m, ok)
	}
	if err := config.SaveRouteCacheFile(dir, cloudflare_ech.ExportRouteCache()); err != nil {
		t.Fatalf("SaveRouteCacheFile failed: %v", err)
	}
	loaded := config.LoadRouteCacheFile(dir)
	if loaded["example.com"] != "ech-self" {
		t.Fatalf("unexpected loaded route cache: %+v", loaded)
	}
}
