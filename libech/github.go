// libech/github.go
//
// Dedicated fallback path for GitHub-hosted content.
//
// Why a dedicated path exists at all:
//
// github.com and raw.githubusercontent.com are NOT on Cloudflare, so ECH cannot
// carry them (measured 2026-11-29: `ech` returns "tls: handshake failure" on
// both, every time). They can only be reached through the SNI-camouflage
// channel, and for github.com that channel is stable:
//
//	github.com              fragment 200 x3, sni 200 x3, ech handshake failure
//	raw.githubusercontent.com  sni 200 x1 out of 3, otherwise dial i/o timeout
//
// raw.githubusercontent.com is the problem: the connection is reset or times
// out at the TCP layer most of the time, so the content that EhViewer actually
// needs (the EhTagTranslation sha1 + JSON) frequently never arrives.
//
// Fallback mirrors were measured to be dramatically better than the blocked
// direct path:
//
//	mirror                     raw 40 B     raw 1.45 MB        github.com HTML
//	gh-proxy.com               200 0.59 s   200 1.82 s         200 71817 B
//	ghproxy.imciel.com         200 --       200 1.56 s         404 (raw only)
//	gh-proxy.org               200 0.58 s   200 2.30 s         301 (not handled)
//
// Integrity was verified rather than assumed: the 1,455,471-byte payload
// served by both mirrors hashes to c51a8fe8c1690baa3be9ffa7e1da2c1a8be69f63,
// exactly the sha1 the upstream .sha1 file advertises, and two independent
// mirrors returned byte-identical content for the same file.
//
// The mirrors are plain Cloudflare-fronted HTTPS endpoints, so they are fetched
// through ech-proxy's normal ECH path (measured: gh-proxy.com ech 200).
//
// IMPORTANT: the mirrors cache responses (cf-cache-status: HIT, max-age=60) and
// gh-proxy.com ignores Range requests by returning the whole body. Callers that
// hold a checksum, as EhViewer does for tag translations, remain correct because
// a stale body fails its sha1 check and is re-downloaded.
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
)

// githubMirrors lists the prefix proxies used when the direct GitHub path fails.
//
// Order is measured, not guessed:
//   - gh-proxy.com is first because it is the only candidate observed to serve
//     raw files, release assets AND plain github.com HTML pages. It also answers
//     in ~0.6 s for small raw files and ~1.8 s for a 1.45 MB payload.
//   - ghproxy.imciel.com is second: equally fast on raw files but returns 404
//     for github.com pages, so it cannot be the only fallback.
//   - gh-proxy.org is last: it 301-redirects its own root to gh-proxy.com and
//     does not proxy github.com HTML at all. It still serves raw files, and a
//     third independent endpoint is worth keeping for redundancy.
var githubMirrors = []string{
	"https://gh-proxy.com/",
	"https://ghproxy.imciel.com/",
	"https://gh-proxy.org/",
}

// isGitHubHost reports whether host belongs to GitHub.
//
// Deliberately narrow: it matches github.com / *.github.com and
// githubusercontent.com / *.githubusercontent.com, the same set ech-proxy's own
// updater treats as GitHub resources (see netdial.isGitHubResourceURL). Other
// hosts never take the mirror path.
func isGitHubHost(host string) bool {
	h := strings.ToLower(netdial.CleanHost(host))
	if h == "" {
		return false
	}
	if h == "github.com" || strings.HasSuffix(h, ".github.com") {
		return true
	}
	return h == "githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com")
}

// mirrorURL rewrites an original GitHub URL onto a mirror prefix.
//
// The mirrors expect the full original URL appended verbatim, e.g.
//
//	https://gh-proxy.com/https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>
//
// so the query string must be preserved.
func mirrorURL(prefix string, original *url.URL) (string, error) {
	if original == nil {
		return "", fmt.Errorf("nil url")
	}
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return "", fmt.Errorf("empty mirror prefix")
	}
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	// The mirrors expect the full original URL appended verbatim, scheme included.
	target := original.Scheme + "://" + original.Host + original.RequestURI()
	return prefix + target, nil
}

// fetchViaMirrors tries each mirror in order and returns the first usable
// response. Each attempt is bounded by the caller's context, so a hung mirror
// cannot outlive the request deadline.
//
// The returned response always carries a non-nil Body owned by the caller.
func fetchViaMirrors(ctx context.Context, original *url.URL, req *http.Request, ipMode string) (*http.Response, error) {
	if len(githubMirrors) == 0 {
		return nil, fmt.Errorf("no github mirrors configured")
	}
	var lastErr error
	for _, prefix := range githubMirrors {
		target, err := mirrorURL(prefix, original)
		if err != nil {
			lastErr = err
			continue
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			// Deadline already spent; stop instead of burning the remaining
			// mirrors against an expired context.
			return nil, ctxErr
		}
		body, bodyErr := replayBody(req)
		if bodyErr != nil {
			lastErr = bodyErr
			continue
		}
		mirrorReq, err := http.NewRequestWithContext(ctx, req.Method, target, body)
		if err != nil {
			lastErr = err
			continue
		}
		if body != nil {
			if req.ContentLength > 0 {
				mirrorReq.ContentLength = req.ContentLength
			}
		}
		copyHeadersForMirror(mirrorReq.Header, req.Header)

		resp, err := cloudflare_ech.RoundTrip(mirrorReq, ModeECH, ipMode)
		if err != nil {
			lastErr = fmt.Errorf("mirror %s: %w", prefix, err)
			continue
		}
		if resp == nil {
			lastErr = fmt.Errorf("mirror %s: nil response", prefix)
			continue
		}
		// A mirror answering 404/301 means it does not proxy this kind of path
		// (ghproxy.imciel.com on github.com HTML, gh-proxy.org likewise). Treat
		// it as a miss and move on rather than surfacing a bogus status.
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMovedPermanently {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			lastErr = fmt.Errorf("mirror %s: %s", prefix, resp.Status)
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no github mirror succeeded")
	}
	return nil, lastErr
}

// copyHeadersForMirror forwards the caller's headers, dropping the ones that
// describe the original connection rather than the request.
func copyHeadersForMirror(dst, src http.Header) {
	for k, vs := range src {
		switch strings.ToLower(k) {
		case "host", "connection", "content-length", "accept-encoding":
			// Host must be the mirror's own. Content-Length is recomputed by Go.
			// Accept-Encoding is dropped because it is re-set to identity below.
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
	// Always identity, even when the caller asked for gzip/br.
	//
	// The body is returned to the host app as opaque bytes (it writes them
	// straight into an HTTP response or a file). Letting Go negotiate and
	// transparently decompress, or letting the app receive compressed bytes it
	// will not decode, both produce a corrupt payload. ech-proxy's own libech
	// request path sets identity for the same reason.
	dst.Set("Accept-Encoding", "identity")
}

// shouldFallbackToMirror decides whether a failed GitHub request is worth
// retrying through the mirrors.
//
// Certificate failures are NOT retried: they mean the TLS peer presented a
// certificate for the wrong host, which a mirror cannot fix and which the host
// app must see (it is a security signal, not a connectivity problem).
//
// The caller only reaches this function after the normal channel already failed,
// so everything else here is a connectivity failure and does benefit from the
// mirror path.
func shouldFallbackToMirror(err error) bool {
	if err == nil {
		return false
	}
	if cloudflare_ech.IsCertError(err) {
		return false
	}
	return true
}

// replayBody produces a fresh copy of the request body for a retry.
//
// http.Request bodies are single-use: whatever the first (failed) attempt
// consumed cannot be read again. executeRequest always installs GetBody for
// bodies it built (see buildHTTPRequest), so the mirror retry rebuilds from
// there; a request without GetBody and without a body is a plain GET/HEAD and
// simply has no body to replay.
func replayBody(req *http.Request) (io.Reader, error) {
	if req == nil || req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	if req.GetBody == nil {
		return nil, fmt.Errorf("request body is not replayable (no GetBody)")
	}
	rc, err := req.GetBody()
	if err != nil {
		return nil, fmt.Errorf("replay request body: %w", err)
	}
	return rc, nil
}
