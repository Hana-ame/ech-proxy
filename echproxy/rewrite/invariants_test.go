package rewrite

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDefaultRemoteAssetsUseRemoteURLs guards that ads.js / pac.txt / bypass.txt /
// adult.txt / block.json come from the remote bare-domain defaults, never from certs/.
func TestDefaultRemoteAssetsUseRemoteURLs(t *testing.T) {
	cases := []struct {
		name   string
		url    string
		suffix string
	}{
		{"ads.js", DefaultAdScriptURL, "/ads.js"},
		{"pac.txt", DefaultWhitelistURL, "/pac.txt"},
		{"bypass.txt", DefaultBypassURL, "/bypass.txt"},
		{"adult.txt", DefaultAdultSitesURL, "/adult.txt"},
		{"block.json", DefaultBlocklistURL, "/block.json"},
	}
	for _, tc := range cases {
		if !strings.HasPrefix(tc.url, "https://") {
			t.Errorf("%s default URL must be https, got %q", tc.name, tc.url)
		}
		if !strings.HasSuffix(tc.url, tc.suffix) {
			t.Errorf("%s default URL %q must end with %q", tc.name, tc.url, tc.suffix)
		}
		if strings.Contains(tc.url, "certs/") {
			t.Errorf("%s default URL must not point into certs/: %q", tc.name, tc.url)
		}
	}
}

// TestSensitiveBypassDefaultsLiveInBypassDefaults guards that the built-in
// sensitive bypass list stays defined in bypass_defaults.go.
func TestSensitiveBypassDefaultsLiveInBypassDefaults(t *testing.T) {
	src, err := os.ReadFile("bypass_defaults.go")
	if err != nil {
		t.Fatalf("read bypass_defaults.go: %v", err)
	}
	if !strings.Contains(string(src), "DefaultSensitiveBypassDomains") {
		t.Fatal("bypass_defaults.go must expose DefaultSensitiveBypassDomains")
	}
	if len(DefaultSensitiveBypassDomains()) == 0 {
		t.Fatal("DefaultSensitiveBypassDomains must not be empty")
	}
}

// TestLegacyRemoteAssetsAbsentFromCertsDir guards that certs/l.moonchan.xyz/
// (8443-only) does not regain the remote asset files.
func TestLegacyRemoteAssetsAbsentFromCertsDir(t *testing.T) {
	for _, name := range []string{"ads.js", "pac.txt", "bypass.txt"} {
		p := filepath.Join("..", "..", "certs", "l.moonchan.xyz", name)
		if _, err := os.Stat(p); err == nil {
			t.Errorf("certs/l.moonchan.xyz/%s must not exist (remote assets are served from the bare domain)", name)
		} else if !os.IsNotExist(err) {
			t.Errorf("stat %s: %v", p, err)
		}
	}
}