package echproxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
)

// stubProxyServerRT 把 roundTripFn 换成可断言的桩：记录上游请求的 Host/URL/Referer/传参 mode，
// 并回一个固定的 200 响应，使新出口的转发与头处理可离线验证（不打真实网络）。
func stubProxyServerRT(t *testing.T, capture *[]*http.Request) {
	t.Helper()
	orig := roundTripFn
	roundTripFn = func(req *http.Request, mode, ipMode string) (*http.Response, error) {
		if capture != nil {
			*capture = append(*capture, req)
		}
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{},
			Request:    req,
		}
		resp.Header.Set("Content-Type", "text/plain")
		resp.Body = http.NoBody
		return resp, nil
	}
	t.Cleanup(func() { roundTripFn = orig })
}

func TestProxyServerHandlerUsesProxyHost(t *testing.T) {
	var captured []*http.Request
	stubProxyServerRT(t, &captured)

	handler := newProxyServerHandler(ProxyServerOptions{IPMode: "v4"})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/some/path?keep=1&proxy_host=example.com", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	if len(captured) != 1 {
		t.Fatalf("roundTripFn calls = %d, want 1", len(captured))
	}
	up := captured[0]
	if up.Host != "example.com" {
		t.Errorf("upstream req.Host = %q, want example.com", up.Host)
	}
	if got := up.URL.String(); got != "https://example.com/some/path?keep=1" {
		t.Errorf("upstream URL = %q, want https://example.com/some/path?keep=1", got)
	}
	if rec.Header().Get("X-Proxy-Status") != "success" {
		t.Errorf("X-Proxy-Status = %q, want success", rec.Header().Get("X-Proxy-Status"))
	}
}

func TestProxyServerHandlerMissingHostShowsGenerator(t *testing.T) {
	stubProxyServerRT(t, nil)
	handler := newProxyServerHandler(ProxyServerOptions{})
	// 根路径：应返回 URL 生成器页（对齐 api-pack），而非报错。
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("root no host: status = %d, want 200 (generator page), body=%q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("root no host Content-Type = %q, want text/html", ct)
	}
	if !strings.Contains(rec.Body.String(), "Proxy URL Generator") {
		t.Errorf("root no host body missing generator page marker")
	}
	// 其它路径：重定向回门户。
	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/foo", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusFound {
		t.Fatalf("other path no host: status = %d, want 302", rec2.Code)
	}
}

func TestProxyServerHandlerCORSPreflight(t *testing.T) {
	stubProxyServerRT(t, nil)
	handler := newProxyServerHandler(ProxyServerOptions{})
	req := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8080/", nil)
	req.Header.Set("Origin", "https://example.org")
	req.Header.Set("Access-Control-Request-Headers", "X-Host")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS: status = %d, want 204", rec.Code)
	}
	if acao := rec.Header().Get("Access-Control-Allow-Origin"); acao != "https://example.org" {
		t.Errorf("OPTIONS ACAO = %q, want reflected origin", acao)
	}
	// 关键安全断言：绝不回写 Allow-Credentials，避免任意网页带凭据读 loopback 反代响应。
	if creds := rec.Header().Get("Access-Control-Allow-Credentials"); creds != "" {
		t.Errorf("OPTIONS must not set Allow-Credentials, got %q", creds)
	}
}

func TestProxyServerHandlerPostBodyReplayedOnFallback(t *testing.T) {
	origRT := roundTripFn
	roundTripFn = func(req *http.Request, mode, ipMode string) (*http.Response, error) {
		// 全部 4 种本地通道均失败；body 已被消费，验证回退能否重放。
		_, _ = io.ReadAll(req.Body)
		baseErr := errors.New("all local modes blocked")
		return nil, &cloudflare_ech.AllModesFailedError{
			Host:      req.Host,
			Attempted: cloudflare_ech.AllTransportModes,
			Errs: map[string]error{
				"direct":    baseErr,
				"fragment":  baseErr,
				"sni-front": baseErr,
				"sni-none":  baseErr,
				"ech-cf":    baseErr,
				"ech-self":  baseErr,
				"quic":      baseErr,
			},
		}
	}
	t.Cleanup(func() { roundTripFn = origRT })

	var fbBody string
	origFB := getFallbackTransport()
	SetFallbackRoundTripper(roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(req.Body)
		fbBody = string(b)
		return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{}, Body: http.NoBody, Request: req}, nil
	}))
	t.Cleanup(func() { SetFallbackRoundTripper(origFB) })

	handler := newProxyServerHandler(ProxyServerOptions{})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/upload?proxy_host=example.com", strings.NewReader("hello-body"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (fallback succeeded), body=%q", rec.Code, rec.Body.String())
	}
	if fbBody != "hello-body" {
		t.Errorf("fallback replayed body = %q, want %q (POST body must be buffered & replayed)", fbBody, "hello-body")
	}
}

// roundTripperFunc 让测试能以内联闭包充当 http.RoundTripper。
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestProxyServerHandlerIPHostForbidden(t *testing.T) {
	stubProxyServerRT(t, nil)
	handler := newProxyServerHandler(ProxyServerOptions{})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/?proxy_host=127.0.0.1", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("IP target: status = %d, want 403", rec.Code)
	}
}

func TestProxyServerHandlerXHostHeaderAndOverride(t *testing.T) {
	var captured []*http.Request
	stubProxyServerRT(t, &captured)

	handler := newProxyServerHandler(ProxyServerOptions{})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/page", nil)
	req.Header.Set("X-Host", "example.com")
	req.Header.Set("X-Scheme", "http")
	req.Header.Set("X-Referer", "https://referrer.example/")
	req.Header.Set("X-Cookie", "sid=abc")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	if len(captured) != 1 {
		t.Fatalf("roundTripFn calls = %d, want 1", len(captured))
	}
	up := captured[0]
	if up.Host != "example.com" || up.URL.Scheme != "http" {
		t.Errorf("upstream = %s://%s, want http://example.com", up.URL.Scheme, up.Host)
	}
	if got := up.Header.Get("Referer"); got != "https://referrer.example/" {
		t.Errorf("upstream Referer = %q, want https://referrer.example/", got)
	}
	if got := up.Header.Get("Cookie"); got != "sid=abc" {
		t.Errorf("upstream Cookie = %q, want sid=abc", got)
	}
}

func TestProxyServerHandlerParamsJSON(t *testing.T) {
	var captured []*http.Request
	stubProxyServerRT(t, &captured)

	params := map[string]string{"host": "api.example.com", "scheme": "https", "referer": "https://app.example/", "query": "a=1&b=2"}
	raw, _ := json.Marshal(params)
	encoded := base64.RawURLEncoding.EncodeToString(raw)

	handler := newProxyServerHandler(ProxyServerOptions{})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/data?params="+encoded, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	if len(captured) != 1 {
		t.Fatalf("roundTripFn calls = %d, want 1", len(captured))
	}
	up := captured[0]
	if up.Host != "api.example.com" {
		t.Errorf("upstream req.Host = %q, want api.example.com", up.Host)
	}
	if got := up.URL.String(); got != "https://api.example.com/v1/data?a=1&b=2" {
		t.Errorf("upstream URL = %q, want https://api.example.com/v1/data?a=1&b=2", got)
	}
}

func TestProxyServerHandlerRewritesRedirectLocation(t *testing.T) {
	orig := roundTripFn
	roundTripFn = func(req *http.Request, mode, ipMode string) (*http.Response, error) {
		resp := &http.Response{
			StatusCode: http.StatusFound,
			Status:     "302 Found",
			Header:     http.Header{},
			Request:    req,
		}
		resp.Header.Set("Location", "https://example.com/login?next=/dash")
		resp.Body = http.NoBody
		return resp, nil
	}
	t.Cleanup(func() { roundTripFn = orig })

	handler := newProxyServerHandler(ProxyServerOptions{})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/?proxy_host=example.com", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "http://127.0.0.1:8080/login?") || !strings.Contains(loc, "proxy_host=example.com") {
		t.Errorf("Location = %q, want it rewritten to stay inside the proxy exit", loc)
	}
}

func TestServeProxyServerAddr(t *testing.T) {
	if _, ln, err := ServeProxyServer(ProxyServerOptions{Addr: ""}); err != nil || ln != nil {
		t.Fatalf("empty addr should disable exit, got err=%v ln=%v", err, ln)
	}
	if _, _, err := ServeProxyServer(ProxyServerOptions{Addr: "127.0.0.1:443"}); err == nil {
		t.Fatal("443 addr should be refused")
	}
}

func TestProxyServerPartialFailureDoesNotFallBackToUpstreamProxy(t *testing.T) {
	origRT := roundTripFn
	roundTripFn = func(req *http.Request, mode, ipMode string) (*http.Response, error) {
		return nil, errors.New("only direct failed")
	}
	t.Cleanup(func() { roundTripFn = origRT })

	fallbackHit := false
	origFB := getFallbackTransport()
	SetFallbackRoundTripper(roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		fallbackHit = true
		return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{}, Body: http.NoBody, Request: req}, nil
	}))
	t.Cleanup(func() { SetFallbackRoundTripper(origFB) })

	handler := newProxyServerHandler(ProxyServerOptions{})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/page?proxy_host=example.com", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if fallbackHit {
		t.Fatal("proxy-server must NOT fall back to upstream proxy when local modes were not all exhausted")
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}
