//go:build e2e

package main

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
)

// TestMirrorsThroughECH is a manual, network-touching check that the mirror
// prefixes really serve GitHub raw content through ech-proxy's ECH transport.
// Run with: go test ./libech/ -tags e2e -run TestMirrorsThroughECH -v
func TestMirrorsThroughECH(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	raw := "https://raw.githubusercontent.com/EhViewer-NekoInverter/EhTagTranslation/tag-translations/tag-translations/tag-translations-zh-rCN.json.sha1"

	for _, prefix := range githubMirrors {
		target, err := mirrorURL(prefix, mustURL(t, raw))
		if err != nil {
			t.Fatalf("%s: %v", prefix, err)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := cloudflare_ech.RoundTrip(req, ModeECH, "v4")
		if err != nil {
			t.Logf("%-30s ERROR %v", prefix, err)
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		t.Logf("%-30s %d %d bytes -> %s", prefix, resp.StatusCode, len(b), string(b))
		if resp.StatusCode == http.StatusOK && len(b) == 40 {
			return // first working mirror is enough to prove the path
		}
	}
	t.Fatal("no mirror served the raw file")
}
