package echproxy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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

func TestProxyServerHandlerMissingHostIs400(t *testing.T) {
	stubProxyServerRT(t, nil)
	handler := newProxyServerHandler(ProxyServerOptions{})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing proxy_host: status = %d, want 400", rec.Code)
	}
}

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
