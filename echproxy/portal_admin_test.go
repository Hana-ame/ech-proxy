package echproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Hana-ame/ech-proxy/echproxy/config"
)

func newAdminTestEngine(auth *AuthConfig) http.Handler {
	return NewEngineWithOptions(EngineOptions{
		Config: &config.Config{},
		Auth:   auth,
	})
}

func doAdminRequest(h http.Handler, method, target, host, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	req.RemoteAddr = remoteAddr
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestAdminEndpointsRejectAnonymousRemote 验证 8443 门户公网暴露时：
// 匿名远程请求不能读取 /statusz、/debug/log（含下载与 crash 参数），且伪造 X-Forwarded-For 无效；
// 回环客户端仍然可以正常访问。
func TestAdminEndpointsRejectAnonymousRemote(t *testing.T) {
	h := newAdminTestEngine(nil)

	remote := "198.51.100.7:45678"
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/statusz", "l.moonchan.xyz:8443", remote, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("remote anonymous /statusz = %d, want 404", rec.Code)
	}
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/debug/log", "l.moonchan.xyz:8443", remote, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("remote anonymous /debug/log = %d, want 404", rec.Code)
	}
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/debug/log?download=1", "l.moonchan.xyz:8443", remote, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("remote anonymous /debug/log?download=1 = %d, want 404", rec.Code)
	}
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/debug/log?crash=1", "l.moonchan.xyz:8443", remote, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("remote anonymous /debug/log?crash=1 = %d, want 404", rec.Code)
	}
	// 不信任 X-Forwarded-For：伪造回环来源不能绕过管理端点限制。
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/statusz", "l.moonchan.xyz:8443", remote, map[string]string{"X-Forwarded-For": "127.0.0.1"}); rec.Code != http.StatusNotFound {
		t.Fatalf("remote /statusz with spoofed X-Forwarded-For = %d, want 404", rec.Code)
	}

	loop := "127.0.0.1:45678"
	if rec := doAdminRequest(h, http.MethodGet, "http://127.0.0.1:8443/statusz", "127.0.0.1:8443", loop, nil); rec.Code != http.StatusOK {
		t.Fatalf("loopback /statusz = %d, want 200", rec.Code)
	}
	if rec := doAdminRequest(h, http.MethodGet, "http://127.0.0.1:8443/debug/log?download=1", "127.0.0.1:8443", loop, nil); rec.Code != http.StatusOK {
		t.Fatalf("loopback /debug/log?download=1 = %d, want 200", rec.Code)
	}

	// 公开端点不受影响：/proxy.pac、/healthz 供客户端/浏览器正常访问。
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/proxy.pac", "l.moonchan.xyz:8443", remote, nil); rec.Code != http.StatusOK {
		t.Fatalf("remote /proxy.pac = %d, want 200", rec.Code)
	}
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/healthz", "l.moonchan.xyz:8443", remote, nil); rec.Code != http.StatusOK {
		t.Fatalf("remote /healthz = %d, want 200", rec.Code)
	}
}

// TestAdminEndpointsAllowAuthenticatedRemote 验证配置了认证后，远程客户端可通过
// Authorization: Bearer <token> 访问管理端点；错误凭据仍然返回 404。
func TestAdminEndpointsAllowAuthenticatedRemote(t *testing.T) {
	h := newAdminTestEngine(&AuthConfig{Token: "secret-admin-token"})
	remote := "198.51.100.7:45678"

	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/statusz", "l.moonchan.xyz:8443", remote, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("remote no-cred /statusz = %d, want 404", rec.Code)
	}
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/statusz", "l.moonchan.xyz:8443", remote, map[string]string{"Authorization": "Bearer wrong-token"}); rec.Code != http.StatusNotFound {
		t.Fatalf("remote wrong-token /statusz = %d, want 404", rec.Code)
	}
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/statusz", "l.moonchan.xyz:8443", remote, map[string]string{"Authorization": "Bearer secret-admin-token"}); rec.Code != http.StatusOK {
		t.Fatalf("remote bearer /statusz = %d, want 200", rec.Code)
	}
	if rec := doAdminRequest(h, http.MethodGet, "http://l.moonchan.xyz:8443/debug/log", "l.moonchan.xyz:8443", remote, map[string]string{"Authorization": "Bearer secret-admin-token"}); rec.Code != http.StatusOK {
		t.Fatalf("remote bearer /debug/log = %d, want 200", rec.Code)
	}
	// 回环客户端即使配置了认证也无需额外带凭据（托盘/本机浏览器行为不变）。
	if rec := doAdminRequest(h, http.MethodGet, "http://127.0.0.1:8443/statusz", "127.0.0.1:8443", "127.0.0.1:45678", nil); rec.Code != http.StatusOK {
		t.Fatalf("loopback /statusz with auth configured = %d, want 200", rec.Code)
	}
}