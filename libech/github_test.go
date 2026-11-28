package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
)

func TestIsGitHubHost(t *testing.T) {
	cases := map[string]bool{
		"github.com":                     true,
		"GitHub.com":                     true,
		"api.github.com":                 true,
		"raw.githubusercontent.com":      true,
		"githubusercontent.com":          true,
		"objects.githubusercontent.com":  true,
		"e-hentai.org":                   false,
		"ehgt.org":                       false,
		"github.com.evil.example":        false,
		"notgithub.com":                  false,
		"":                               false,
		"raw.githubusercontent.com:443":  true,
		"api.github.com.evil.example.co": false,
	}
	for host, want := range cases {
		if got := isGitHubHost(host); got != want {
			t.Errorf("isGitHubHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestMirrorURL(t *testing.T) {
	orig, err := url.Parse("https://raw.githubusercontent.com/o/r/main/dir/file.json?x=1&y=2")
	if err != nil {
		t.Fatal(err)
	}
	got, err := mirrorURL("https://gh-proxy.com/", orig)
	if err != nil {
		t.Fatal(err)
	}
	// The mirrors expect the entire original URL (scheme included) appended.
	want := "https://gh-proxy.com/https://raw.githubusercontent.com/o/r/main/dir/file.json?x=1&y=2"
	if got != want {
		t.Fatalf("mirrorURL = %q, want %q", got, want)
	}

	// A prefix without a trailing slash must still produce a valid target.
	got2, err := mirrorURL("https://ghproxy.imciel.com", orig)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got2, "https://ghproxy.imciel.com/https://") {
		t.Fatalf("prefix without trailing slash produced %q", got2)
	}

	if _, err := mirrorURL("", orig); err == nil {
		t.Fatal("expected error for empty prefix")
	}
	if _, err := mirrorURL("https://gh-proxy.com/", nil); err == nil {
		t.Fatal("expected error for nil url")
	}
}

func TestShouldFallbackToMirror(t *testing.T) {
	if shouldFallbackToMirror(nil) {
		t.Fatal("nil error must not fall back")
	}
	// A certificate failure is a security signal a mirror cannot fix.
	certErr := &cloudflare_ech.CertError{Host: "github.com"}
	if shouldFallbackToMirror(certErr) {
		t.Fatal("cert error must not fall back")
	}
	if !shouldFallbackToMirror(errors.New("read tcp: connection reset by peer")) {
		t.Fatal("connectivity error must fall back")
	}
	if !shouldFallbackToMirror(context.DeadlineExceeded) {
		t.Fatal("timeout must fall back")
	}
}

func TestCopyHeadersForMirrorStripsConnectionHeaders(t *testing.T) {
	src := http.Header{}
	src.Set("Host", "raw.githubusercontent.com")
	src.Set("Connection", "keep-alive")
	src.Set("Content-Length", "123")
	src.Set("User-Agent", "TestAgent/1.0")
	src.Add("Accept", "application/json")

	dst := http.Header{}
	copyHeadersForMirror(dst, src)

	for _, banned := range []string{"Host", "Connection", "Content-Length"} {
		if dst.Get(banned) != "" {
			t.Errorf("header %s should have been stripped, got %q", banned, dst.Get(banned))
		}
	}
	if dst.Get("User-Agent") != "TestAgent/1.0" {
		t.Errorf("User-Agent lost: %q", dst.Get("User-Agent"))
	}
	if dst.Get("Accept") != "application/json" {
		t.Errorf("Accept lost: %q", dst.Get("Accept"))
	}
	// Go must not be allowed to add gzip behind our back.
	if dst.Get("Accept-Encoding") != "identity" {
		t.Errorf("Accept-Encoding = %q, want identity", dst.Get("Accept-Encoding"))
	}

	// A caller-supplied encoding must be overridden: the body is handed to the
	// host app as opaque bytes, so it must never arrive compressed.
	src2 := http.Header{}
	src2.Set("Accept-Encoding", "br")
	dst2 := http.Header{}
	copyHeadersForMirror(dst2, src2)
	if got := dst2.Get("Accept-Encoding"); got != "identity" {
		t.Errorf("caller Accept-Encoding must be forced to identity, got %q", got)
	}
}

func TestReplayBody(t *testing.T) {
	// No body at all: fine, nothing to replay.
	req, _ := http.NewRequest(http.MethodGet, "https://github.com/x", nil)
	if r, err := replayBody(req); err != nil || r != nil {
		t.Fatalf("empty body: r=%v err=%v", r, err)
	}

	// A body with GetBody installed (what executeRequest builds): replayable.
	req2, _ := http.NewRequest(http.MethodPost, "https://github.com/x", strings.NewReader("payload"))
	req2.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("payload")), nil
	}
	r, err := replayBody(req2)
	if err != nil {
		t.Fatalf("replayBody error: %v", err)
	}
	got, _ := io.ReadAll(r)
	if string(got) != "payload" {
		t.Fatalf("replayed body = %q, want payload", got)
	}

	// A non-replayable body must be reported instead of silently sending nothing.
	req3, _ := http.NewRequest(http.MethodPost, "https://github.com/x", strings.NewReader("x"))
	req3.GetBody = nil
	if _, err := replayBody(req3); err == nil {
		t.Fatal("expected error for non-replayable body")
	}
}

// TestGitHubMirrorOrderIsMeasured locks the fallback order to what was actually
// measured on 2026-11-29. gh-proxy.com is first because it is the only candidate
// that served raw files, release assets AND github.com HTML; reordering without
// re-measuring would silently point GitHub page fetches at a raw-only mirror
// (which answers 404) and waste a round trip on every request.
func TestGitHubMirrorOrderIsMeasured(t *testing.T) {
	want := []string{
		"https://gh-proxy.com/",
		"https://ghproxy.imciel.com/",
		"https://gh-proxy.org/",
	}
	if len(githubMirrors) != len(want) {
		t.Fatalf("githubMirrors has %d entries, want %d", len(githubMirrors), len(want))
	}
	for i := range want {
		if githubMirrors[i] != want[i] {
			t.Fatalf("githubMirrors[%d] = %q, want %q", i, githubMirrors[i], want[i])
		}
	}
}
