// libech/mode.go
//
// Transport-mode selection for the generic function-based library.
//
// Empirically verified on 2026-11-28 (see libech/mode_test.go for the logic
// being asserted, and the probe notes below for how the facts were obtained):
//
//   - Cloudflare fronts its customers with an ECH-capable edge. ech-proxy does
//     NOT read the target origin's own `ech=` SvcParam; it fetches the generic
//     ECHConfigList of the shell domain `cloudflare-ech.com` and replays it
//     against the target host. That is exactly the "blind ECH probe" behaviour:
//     if the site is on Cloudflare, ECH works even when the origin publishes no
//     HTTPS RR with an `ech=` key.
//       * e-hentai.org      -> 172.66.132.196/172.66.140.62  (CF, no ech= key)
//       * exhentai.org      -> CF, publishes ech=
//       * proxy.moonchan.xyz-> CF, publishes ech=
//   - Non-Cloudflare origins cannot complete an ECH handshake at all, because
//     the ECHConfigList belongs to Cloudflare's client-facing edge. Those need
//     TLS ClientHello fragmentation or SNI camouflage instead.
//       * ehgt.org                -> 62.112.8.152 etc. (own NS ns1.ehgt.org)
//       * github.com              -> AWS DNS NS
//       * raw.githubusercontent.com -> AWS DNS NS
//
// Therefore: pick "ech" only when the resolved IPs are inside Cloudflare's
// ranges, and fall back to the adaptive ("") race otherwise. The adaptive path
// itself tries fragment -> SNI -> ECH/sni race and caches the winning mode per
// host, so a wrong guess self-corrects after one request.

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
)

// resolveMode decides which echproxy/ech transport mode to use for a host.
//
// explicit is the caller-supplied mode from RequestSpec.Mode. When it is one of
// the known modes it always wins (the host app may know better, e.g. via a user
// override). When it is empty the mode is derived from DNS: Cloudflare ranges
// get "ech" (blind ECH probe), everything else gets ModeAuto so that fragment /
// SNI / ECH racing picks whatever actually works.
func resolveMode(ctx context.Context, host, explicit, ipMode string) string {
	switch strings.ToLower(strings.TrimSpace(explicit)) {
	case ModeECH:
		return ModeECH
	case ModeSNI:
		return ModeSNI
	case ModeFragment, "bypass", "gfw":
		// echproxy/ech.RoundTrip treats bypass/gfw as aliases of fragment.
		return ModeFragment
	case ModeDirect:
		return ModeDirect
	case "auto":
		return ModeAuto
	}

	host = netdial.CleanHost(host)
	if host == "" {
		return ModeAuto
	}

	// Reuse echproxy's own resolver (DoH-first) so the decision matches the DNS
	// view the transports themselves will use; a plain net.LookupIP could see a
	// different (poisoned) answer than the DoH path.
	ips, err := cloudflare_ech.ResolveHostIPsByMode(ctx, host, ipMode)
	if err != nil {
		// Unknown: try the adaptive race rather than betting everything on ECH.
		return ModeAuto
	}
	return modeForIPs(ips)
}

// modeForIPs maps a resolved address set to a transport mode. Split out from
// resolveMode so the decision table is unit-testable without network access.
//
// Empty input means "resolution returned nothing", which is not the same as
// "resolved to Cloudflare": stay on ModeAuto so the adaptive path can find a
// working channel instead of hard-failing on ECH.
func modeForIPs(ips []string) string {
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if netdial.IsCloudflareIP(ip) {
			// Cloudflare edge terminates ECH for every zone it fronts, whether or
			// not the zone itself publishes an ech= SvcParam. ech-proxy replays the
			// generic cloudflare-ech.com ECHConfigList, so blind ECH works here.
			return ModeECH
		}
	}
	return ModeAuto
}

// newDispatcher returns the doFunc handed to executeRequest. It resolves the
// per-request mode and delegates to echproxy/ech.RoundTrip, which is the same
// dispatch the desktop proxy uses (DoH, cert validation, h2 sharding, racing).
//
// The request context already carries the caller's timeout (executeRequest
// derives it from RequestSpec.TimeoutMs), so DNS lookups done for the mode
// decision share that budget instead of adding a second, independent deadline.
func newDispatcher() doFunc {
	return func(req *http.Request, mode string, ipMode ...string) (*http.Response, error) {
		host := ""
		ctx := context.Background()
		if req != nil {
			if req.URL != nil {
				host = req.URL.Hostname()
			}
			if req.Context() != nil {
				ctx = req.Context()
			}
		}
		family := ""
		if len(ipMode) > 0 {
			family = ipMode[0]
		}
		resolved := resolveMode(ctx, host, mode, family)
		resp, err := cloudflare_ech.RoundTrip(req, resolved, family)
		if err == nil {
			return resp, nil
		}

		// GitHub has no ECH-capable path (its hosts are not on Cloudflare) and
		// raw.githubusercontent.com is frequently reset at the TCP layer, so it
		// gets one dedicated retry through the prefix mirrors. Everything else
		// reports its error unchanged. See libech/github.go for the measurements
		// behind the mirror list.
		if !isGitHubHost(host) || !shouldFallbackToMirror(err) || req == nil || req.URL == nil {
			return nil, err
		}
		// The failed attempt may have consumed the body; the mirror needs its own
		// copy, which fetchViaMirrors rebuilds via req.GetBody.
		if ctx.Err() != nil {
			return nil, err
		}
		fallbackResp, fallbackErr := fetchViaMirrors(ctx, req.URL, req, family)
		if fallbackErr != nil {
			// Report both layers: the direct error explains why the fallback ran,
			// and the mirror error explains why it did not help.
			return nil, errors.Join(err, fallbackErr)
		}
		return fallbackResp, nil
	}
}
