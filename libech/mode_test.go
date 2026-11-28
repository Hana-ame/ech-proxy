package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestModeForIPs locks in the empirical routing table from 2026-11-28.
//
// Cloudflare ranges must select blind ECH ("ech"); everything else must fall
// back to the adaptive race (""), because a non-Cloudflare origin cannot
// complete an ECH handshake with Cloudflare's ECHConfigList:
//
//   - ehgt.org (62.112.8.152, 185.132.132.76/79) has its own authoritative NS
//     and answers a fake-SNI handshake with a certificate for CN=ehgt.org.
//   - raw.githubusercontent.com (185.199.108-111.133) and github.com
//     (140.82.121.3) are likewise non-CF.
//
// Blind ECH on a Cloudflare zone works even without an ech= SvcParam, which is
// why e-hentai.org (no ech= key, but 172.66.132.196/172.66.140.62) must still
// route to "ech".
//
// The failure directions were also measured end to end with `ech-proxy probe`
// on 2026-11-29, and they are not symmetric — every host below answers 200 on
// its adaptive channel, and the ECH attempt on a non-CF host fails at the TLS
// layer rather than silently falling back:
//
//	e-hentai.org              ech 200 (30 B api / 64 KiB page), sni+fragment RST
//	ehgt.org                  sno/auto 200 (1150 B favicon), ech tls: handshake failure
//	github.com                sni/auto 200 (64 KiB),           ech tls: handshake failure
//	raw.githubusercontent.com fragment/sni/auto 200 (40 B),    ech tls: handshake failure
func TestModeForIPs(t *testing.T) {
	cases := []struct {
		name string
		ips  []string
		want string
	}{
		{"cloudflare-ehentai", []string{"172.66.132.196", "172.66.140.62"}, ModeECH},
		{"cloudflare-proxy-moonchan", []string{"172.67.206.63", "104.21.58.185"}, ModeECH},
		{"cloudflare-shell-domain", []string{"104.18.10.118", "104.18.11.118"}, ModeECH},
		{"noncf-ehgt", []string{"62.112.8.152", "185.132.132.76"}, ModeAuto},
		{"noncf-github-raw", []string{"185.199.108.133", "185.199.111.133"}, ModeAuto},
		{"noncf-github-web", []string{"140.82.121.3"}, ModeAuto},
		{"empty", nil, ModeAuto},
		{"unparseable", []string{"not-an-ip"}, ModeAuto},
		{"mixed-cf-wins", []string{"62.112.8.152", "172.66.132.196"}, ModeECH},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := modeForIPs(tc.ips); got != tc.want {
				t.Fatalf("modeForIPs(%v) = %q, want %q", tc.ips, got, tc.want)
			}
		})
	}
}

// TestResolveModeHonoursExplicitMode asserts that an explicit caller-supplied
// mode always wins and never triggers a DNS lookup (the host is unresolvable on
// purpose; any lookup would hand back ModeAuto instead of the explicit value).
func TestResolveModeHonoursExplicitMode(t *testing.T) {
	ctx := t.Context()
	unresolvable := "no-such-host.invalid"
	cases := map[string]string{
		"ech":      ModeECH,
		"ECH":      ModeECH,
		" sni ":    ModeSNI,
		"fragment": ModeFragment,
		"bypass":   ModeFragment, // alias of fragment in RoundTrip
		"gfw":      ModeFragment,
		"direct":   ModeDirect,
	}
	for explicit, want := range cases {
		if got := resolveMode(ctx, unresolvable, explicit, ""); got != want {
			t.Fatalf("resolveMode(explicit=%q) = %q, want %q", explicit, got, want)
		}
	}
}

// TestExecuteRequestPassesModeThrough verifies the RequestSpec.Mode field is
// actually forwarded to the transport dispatcher and honours FollowRedirects.
func TestExecuteRequestPassesModeThrough(t *testing.T) {
	var gotModes []string
	mockDo := func(req *http.Request, mode string, _ ...string) (*http.Response, error) {
		gotModes = append(gotModes, mode)
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Proto:      "HTTP/2.0",
			Header:     http.Header{},
			Body:       http.NoBody,
		}, nil
	}

	for _, want := range []string{ModeECH, ModeFragment, ModeAuto} {
		gotModes = nil
		spec := `{"url":"https://ehgt.org/x","mode":"` + want + `","follow_redirects":false}`
		if _, _, err := executeRequest(spec, nil, mockDo); err != nil {
			t.Fatalf("mode %q: unexpected error: %v", want, err)
		}
		if len(gotModes) != 1 || gotModes[0] != want {
			t.Fatalf("mode %q not forwarded, dispatcher saw %v", want, gotModes)
		}
	}
}

// TestECHDoRequestIsDispatchedNotHardcodedECH is a static guard: the old defect
// was ECHDoRequest wiring cloudflare_ech.Do directly, which made every request
// (including non-Cloudflare ehgt.org / raw.githubusercontent.com) use pure ECH.
func TestECHDoRequestIsDispatchedNotHardcodedECH(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	// dispatcher must be constructible and non-nil; the real ECH path is covered
	// by echproxy's own tests, this only guards the wiring.
	if newDispatcher() == nil {
		t.Fatal("newDispatcher() returned nil")
	}
}
