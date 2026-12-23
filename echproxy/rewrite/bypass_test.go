package rewrite

import (
	"testing"
)

func TestDefaultSensitiveBypassDomainsAlwaysActive(t *testing.T) {
	mgr := NewAdScriptManager(AdScriptOptions{})
	for _, host := range []string{
		"mybank.icbc.com.cn",
		"www.paypal.com",
		"vault.bitwarden.com",
		"download.windowsupdate.com",
		"login.microsoftonline.com",
	} {
		if !mgr.IsBypassed(host) {
			t.Errorf("expected sensitive domain %q to be bypassed by default", host)
		}
	}
	if mgr.IsBypassed("pixiv.net") {
		t.Error("non-sensitive domain pixiv.net should not be in DefaultSensitiveBypassDomains")
	}
}

func TestDefaultSensitiveBypassDomainsImmutableAndPKICoverage(t *testing.T) {
	s1 := DefaultSensitiveBypassDomains()
	if len(s1) == 0 {
		t.Fatal("expected non-empty DefaultSensitiveBypassDomains")
	}
	orig := s1[0]
	s1[0] = "evil.invalid"
	s2 := DefaultSensitiveBypassDomains()
	if s2[0] != orig {
		t.Fatalf("DefaultSensitiveBypassDomains mutated across calls: got %q, want %q", s2[0], orig)
	}

	mgr := NewAdScriptManager(AdScriptOptions{})
	for _, host := range []string{
		"open.weixin.qq.com",
		"login.weixin.qq.com",
		"accounts.google.com",
		"crl.apple.com",
		"pay.weixin.qq.com",
		"crl3.digicert.com",
		"crl.pki.goog",
		"ocsp.starfieldtech.com",
		"crl.starfieldtech.com",
		"ocsp.verisign.com",
		"ocsp.sectigo.com",
		"ocsp.usertrust.com",
		"ocsp.globalsign.com",
	} {
		if !mgr.IsBypassed(host) {
			t.Errorf("expected %q to be protected by DefaultSensitiveBypassDomains", host)
		}
	}
	if mgr.IsBypassed("mp.weixin.qq.com") {
		t.Error("mp.weixin.qq.com must NOT be bypassed by DefaultSensitiveBypassDomains")
	}
}

func TestDirectBypassSeparatedFromProxyBypass(t *testing.T) {
	mgr := NewAdScriptManager(AdScriptOptions{})
	for _, host := range []string{"download.windowsupdate.com", "mybank.icbc.com.cn", "www.alipay.com", "crl.apple.com"} {
		if !mgr.IsDirectBypassed(host) {
			t.Errorf("expected %q to be in DirectBypassList", host)
		}
	}
	for _, host := range []string{"accounts.google.com", "claude.ai", "pixiv.net"} {
		if mgr.IsDirectBypassed(host) {
			t.Errorf("did not expect %q to be in DirectBypassList", host)
		}
	}
	proxyBP := mgr.ProxyBypassList()
	if MatchDomainInList("download.windowsupdate.com", proxyBP) || MatchDomainInList("icbc.com.cn", proxyBP) {
		t.Errorf("ProxyBypassList must not contain direct-only domains like windowsupdate.com / icbc.com.cn")
	}
	if !MatchDomainInList("accounts.google.com", proxyBP) {
		t.Errorf("ProxyBypassList should still include foreign auth domain accounts.google.com")
	}
}
