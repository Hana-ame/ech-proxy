package netdial

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestRemoteAssetDefaultsStayOnBareDomain guards that the shared project domain
// (DoH / ads.js / pac.txt / block.json) stays the canonical bare domain.
func TestRemoteAssetDefaultsStayOnBareDomain(t *testing.T) {
	if DefaultSiteHost != "4545810.xyz" {
		t.Fatalf("DefaultSiteHost changed: got %q, want %q (certs/ is 8443-only; remote assets must use the bare domain)", DefaultSiteHost, "4545810.xyz")
	}
}

// TestBootstrapResolvesDefaultSiteHostWithoutDoH guards that 4545810.xyz is
// resolved explicitly instead of being routed through DoH.
func TestBootstrapResolvesDefaultSiteHostWithoutDoH(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatalf("read bootstrap.go: %v", err)
	}
	if !strings.Contains(string(src), "ResolveDefaultSiteHost") {
		t.Fatal("bootstrap.go must resolve 4545810.xyz via ResolveDefaultSiteHost")
	}
}

// TestHappyEyeballsCertificateCheckInvariant guards that certificate
// verification stays enabled unless a certificate check callback is supplied.
func TestHappyEyeballsCertificateCheckInvariant(t *testing.T) {
	src, err := os.ReadFile("happy_eyeballs.go")
	if err != nil {
		t.Fatalf("read happy_eyeballs.go: %v", err)
	}
	pattern := regexp.MustCompile(`InsecureSkipVerify:\s*certCheck != nil`)
	if !pattern.Match(src) {
		t.Fatal("happy_eyeballs.go must keep InsecureSkipVerify gated on certCheck != nil")
	}
}