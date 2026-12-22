package echproxy

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	fallbackProxyMu   sync.RWMutex
	fallbackProxyRaw  string
	fallbackTransport http.RoundTripper
	fallbackHitCount  atomic.Uint64
)

// FallbackHitCount 返回本次进程生命周期内通过服务端回落到上游全局代理的请求总数（供 /statusz 观测）。
func FallbackHitCount() uint64 {
	return fallbackHitCount.Load()
}

// SetFallbackRoundTripper 设置自定义 fallback RoundTripper（供单元测试注入模拟）。
func SetFallbackRoundTripper(rt http.RoundTripper) {
	fallbackProxyMu.Lock()
	defer fallbackProxyMu.Unlock()
	if oldTr, ok := fallbackTransport.(*http.Transport); ok && oldTr != nil {
		oldTr.CloseIdleConnections()
	}
	fallbackTransport = rt
	if rt != nil {
		fallbackProxyRaw = "mock-fallback-proxy"
	} else {
		fallbackProxyRaw = ""
	}
}

// SetFallbackProxy 配置上游备用代理（如本地 v2ray 127.0.0.1:10809），用于在直连分片遭遇 GFW 深度 IP 阻断时无感逃逸。
func SetFallbackProxy(raw string) {
	fallbackProxyMu.Lock()
	defer fallbackProxyMu.Unlock()
	raw = strings.TrimSpace(raw)
	if raw == fallbackProxyRaw {
		return
	}
	fallbackProxyRaw = raw
	u := parseFallbackProxyURL(raw)
	if u == nil {
		if oldTr, ok := fallbackTransport.(*http.Transport); ok && oldTr != nil {
			oldTr.CloseIdleConnections()
		}
		fallbackTransport = nil
		return
	}
	if oldTr, ok := fallbackTransport.(*http.Transport); ok && oldTr != nil {
		oldTr.CloseIdleConnections()
	}
	fallbackTransport = &http.Transport{
		Proxy: http.ProxyURL(u),
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// GetFallbackProxy 获取当前生效的上游备用代理原始字符串。
func GetFallbackProxy() string {
	fallbackProxyMu.RLock()
	defer fallbackProxyMu.RUnlock()
	return fallbackProxyRaw
}

func getFallbackTransport() http.RoundTripper {
	fallbackProxyMu.RLock()
	defer fallbackProxyMu.RUnlock()
	return fallbackTransport
}

// FallbackRoundTrip 用已配置的上游兜底代理发起请求。
// 未配置兜底时返回 (nil, nil)，调用方据此区分「没有兜底」与「兜底也失败」。
// 诊断工具（probe）走的是 cloudflare_ech.RoundTrip，不经过本文件的 handler 兜底链路，
// 必须显式调用本函数才能验证「经上游代理是否可通」。
func FallbackRoundTrip(req *http.Request) (*http.Response, error) {
	rt := getFallbackTransport()
	if rt == nil {
		return nil, nil
	}
	return rt.RoundTrip(req)
}

func parseFallbackProxyURL(raw string) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "direct") {
		return nil
	}
	if strings.HasPrefix(strings.ToUpper(raw), "PROXY ") {
		raw = strings.TrimSpace(raw[6:])
		if idx := strings.Index(raw, ";"); idx != -1 {
			raw = strings.TrimSpace(raw[:idx])
		}
	}
	if strings.Contains(raw, "=") {
		for _, tok := range strings.Split(raw, ";") {
			tok = strings.TrimSpace(tok)
			kv := strings.SplitN(tok, "=", 2)
			if len(kv) == 2 && (strings.EqualFold(kv[0], "http") || strings.EqualFold(kv[0], "https")) {
				raw = strings.TrimSpace(kv[1])
				break
			}
		}
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil
	}
	return u
}
