package echproxy

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/logger"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"github.com/Hana-ame/ech-proxy/echproxy/rewrite"
)

//go:embed assets/proxy-server.html
var paramProxyGeneratorHTML string

// ProxyServerOptions 配置「api-pack proxy_host 兼容出口」这一独立监听端口。
//
// 这是除 PAC 方案（本地 CA MITM + CONNECT）与 443/8443 反代之外的第三个出口：
// 客户端不装 CA、不改系统代理，只把请求打到 -proxy-server 监听地址上，
// 用 proxy_host（或 X-Host 头 / params base64 JSON）指定目标站点，
// 上游请求统一经 cloudflare_ech.RoundTrip 走 fragment / sni / ech 这套转发。
type ProxyServerOptions struct {
	// Addr 为空表示不启用该出口（flag 未传时即为空）。
	Addr string
	Auth *AuthConfig
	// IPMode 为空时 CONNECT 隧道回退到全局当前 ip_mode（与原域名透传语义一致）。
	IPMode string
	// AdScript 为空时本出口不做 bypass.txt 判定；传入后命中 bypass 的域名优先直交 -fallback。
	AdScript            *rewrite.AdScriptManager
	AllowPrivateTargets bool
	Logger              *logger.Manager
}

// proxyParams 对齐 api-pack 的 base64(JSON) 参数包：
// {"host":"...","referer":"...","scheme":"...","origin":"...","query":"..."}
// 其中 query 是目标 URL 的原始 query string，按原样拼回上游请求，
// 使调用方可以把原始 URL 的全部 searchParams 塞进 params 而 URL 上只留一个 params。
type proxyParams struct {
	Host    string `json:"host"`
	Referer string `json:"referer"`
	Scheme  string `json:"scheme"`
	Origin  string `json:"origin"`
	Query   string `json:"query,omitempty"`
}

// proxyHopByHopHeaders 是逐跳传输头集合，转发时双向剥离。
// 与 rewrite 包内部的同名集合保持一致；此处独立声明以避免导出内部实现细节。
var proxyHopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

const (
	proxyServerReadHeaderTimeout = 30 * time.Second
	proxyServerIdleTimeout       = 120 * time.Second
	proxyServerUpstreamTimeout   = 5 * time.Minute
)

func isProxyHopByHop(key string) bool { return proxyHopByHopHeaders[http.CanonicalHeaderKey(key)] }

// newProxyServerHandler 返回 api-pack proxy_host 兼容的 HTTP handler。
// 每个 upstream 请求都经 roundTripFn（= cloudflare_ech.RoundTrip）发出，
// 命中 bypass 或直连失败时按 PAC 主线同一规则回落到已配置的上游兜底代理（-fallback）。
func newProxyServerHandler(opts ProxyServerOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer logger.RecoverAndLog("ProxyServer", func(rec any, _ []byte) {
			if rec == http.ErrAbortHandler {
				panic(http.ErrAbortHandler)
			}
			if !isResponseWritten(w) {
				http.Error(w, "internal proxy error", http.StatusInternalServerError)
			}
		})

		clientIP, _, _ := net.SplitHostPort(r.RemoteAddr)
		if clientIP == "" {
			clientIP = r.RemoteAddr
		}

		// CORS：让任意网页能跨源把本出口当图片/资源反代用（对齐 api-pack 的使用形态）。
		// 安全取舍：绝不回写 Access-Control-Allow-Credentials —— 回写会构成「任意网页可读取
		// 带凭据的 loopback 反代响应」这一已知漏洞（与 /statusz CORS 收敛同一教训）。
		// 图片/资源类跨源读取不需要凭据，功能不受影响。
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS, PATCH, HEAD")
			if h := r.Header.Get("Access-Control-Request-Headers"); h != "" {
				w.Header().Set("Access-Control-Allow-Headers", h)
			}
			w.Header().Set("Access-Control-Max-Age", "86400")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if opts.Auth != nil && opts.Auth.Enabled() {
			ok, err := opts.Auth.Check(r, clientIP)
			if err != nil || !ok {
				w.Header().Set("Proxy-Authenticate", `Basic realm="ech-proxy"`)
				http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
				return
			}
		}

		// 解析 params（URL-safe base64 的 JSON，兼容带填充版本）
		var params proxyParams
		if paramsStr := strings.TrimSpace(r.URL.Query().Get("params")); paramsStr != "" {
			if decoded, derr := base64.RawURLEncoding.DecodeString(paramsStr); derr == nil {
				_ = json.Unmarshal(decoded, &params)
			} else if decoded, derr2 := base64.URLEncoding.DecodeString(paramsStr); derr2 == nil {
				_ = json.Unmarshal(decoded, &params)
			}
		}

		targetHost := firstNonEmpty(
			strings.TrimSpace(r.URL.Query().Get("proxy_host")),
			strings.TrimSpace(r.Header.Get("X-Host")),
			strings.TrimSpace(params.Host),
		)
		targetHost = netdial.CleanHost(targetHost)
		if targetHost == "" {
			// 与 api-pack 一致：未指定目标时，根路径给一个 URL 生成器页，其余路径重定向回门户。
			// 注意：这是「无目标」的友好降级，绝不能与「目标非法」混为一谈。
			switch {
			case r.URL.Path == "/favicon.ico":
				w.Header().Set("Location", "https://moonchan.xyz/favicon.ico")
				w.WriteHeader(http.StatusFound)
			case r.URL.Path == "/" || r.URL.Path == "":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, paramProxyGeneratorHTML)
			default:
				w.Header().Set("Location", "https://moonchan.xyz/")
				w.WriteHeader(http.StatusFound)
			}
			return
		}
		if net.ParseIP(targetHost) != nil || !strings.Contains(targetHost, ".") {
			// 与 CONNECT 的 SSRF 边界一致：本出口是通用反代，禁止拿 IP / 裸主机名当目标，
			// 防止被当成任意内网目标代理刷流量。
			http.Error(w, "Proxy Error: target host must be a domain name", http.StatusForbidden)
			return
		}

		scheme := strings.ToLower(firstNonEmpty(
			strings.TrimSpace(r.URL.Query().Get("proxy_scheme")),
			strings.TrimSpace(r.Header.Get("X-Scheme")),
			strings.TrimSpace(params.Scheme),
			"https",
		))
		if scheme != "http" && scheme != "https" {
			scheme = "https"
		}

		referer := firstNonEmpty(
			strings.TrimSpace(r.URL.Query().Get("proxy_referer")),
			strings.TrimSpace(r.Header.Get("X-Referer")),
			strings.TrimSpace(params.Referer),
		)
		origin := firstNonEmpty(
			strings.TrimSpace(r.URL.Query().Get("proxy_origin")),
			strings.TrimSpace(r.Header.Get("X-Origin")),
			strings.TrimSpace(params.Origin),
		)
		cookieHeader := firstNonEmpty(
			strings.TrimSpace(r.URL.Query().Get("proxy_cookie")),
			strings.TrimSpace(r.Header.Get("X-Cookie")),
		)

		// 目标 query：params.query 承载原始完整 query string（不重编码、保留顺序与转义），
		// 再追加 URL 上剩余的非代理专用 query。
		targetQuery := params.Query
		remaining := r.URL.Query()
		for _, k := range []string{"proxy_host", "proxy_scheme", "proxy_referer", "proxy_cookie", "proxy_origin", "params"} {
			remaining.Del(k)
		}
		if enc := remaining.Encode(); enc != "" {
			if targetQuery != "" {
				targetQuery += "&" + enc
			} else {
				targetQuery = enc
			}
		}

		reqPath := r.URL.Path
		if reqPath == "" {
			reqPath = "/"
		}
		targetURL := scheme + "://" + targetHost + reqPath
		if targetQuery != "" {
			targetURL += "?" + targetQuery
		}

		// 目标端口：显式写在上游 host 上时（如 example.com:8443）原样保留在 targetHost 里。

		reqCtx := cloudflare_ech.WithSNIServerName(r.Context(), "")
		upReq, err := http.NewRequestWithContext(reqCtx, r.Method, targetURL, r.Body)
		if err != nil {
			http.Error(w, "Proxy Error: "+err.Error(), http.StatusInternalServerError)
			return
		}
		rewrite.CopyRawHeaders(upReq.Header, r.Header)
		upReq.Header.Del("Proxy-Connection")
		upReq.Header.Del("Proxy-Authenticate")
		upReq.Header.Del("Proxy-Authorization")
		upReq.Header.Del("Host")
		if origin != "" {
			upReq.Header.Set("Origin", origin)
		} else {
			// 未显式指定 Origin 时删除，避免把客户端的跨源 Origin 原样带给上游（对齐 api-pack）。
			upReq.Header.Del("Origin")
		}
		if referer != "" {
			upReq.Header.Set("Referer", referer)
		} else {
			upReq.Header.Del("Referer")
		}
		if cookieHeader != "" {
			upReq.Header.Set("Cookie", cookieHeader)
		}
		// 客户端可伪造的转发痕迹 / 代理痕迹头不透传，避免上游看到伪造 IP 或代理链。
		for _, k := range []string{
			"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Port",
			"X-Real-Ip", "Forwarded", "True-Client-Ip", "Cf-Connecting-Ip", "X-Client-Ip", "Via",
		} {
			upReq.Header.Del(k)
		}
		// 缓冲小体积请求体（≤ maxBufferedReqBody），使直连失败回退到 -fallback 时能原样重放，
		// 否则 POST/PUT 的 body 在第一次 roundTrip 后已被消费，回退重试会发出空 body。
		var bodyReplay []byte
		if upReq.Body != nil && upReq.ContentLength >= 0 && upReq.ContentLength <= maxBufferedReqBody {
			if b, rerr := io.ReadAll(io.LimitReader(upReq.Body, maxBufferedReqBody+1)); rerr == nil && len(b) <= maxBufferedReqBody {
				bodyReplay = b
				attachReplayBody(upReq, bodyReplay)
			}
		}
		upReq.Host = targetHost
		upReq.ContentLength = r.ContentLength

		start := time.Now()
		isDirectBypassed := opts.AdScript != nil && opts.AdScript.IsDirectBypassed(targetHost, targetHost)
		var resp *http.Response
		// 直连绕过域（国内网银/系统更新/OCSP 等）直接走 direct，绝不消耗上游全局代理流量；
		// bypass.txt 命中的境外绕过域优先直交上游兜底代理（与 PAC 主线同一判定、同一出口）。
		if isDirectBypassed {
			resp, err = roundTripFn(upReq, "direct", opts.IPMode)
		} else if opts.AdScript != nil && opts.AdScript.IsBypassed(targetHost, targetHost) && getFallbackTransport() != nil {
			fbReq := upReq.Clone(reqCtx)
			attachReplayBody(fbReq, bodyReplay)
			if resp2, ferr := getFallbackTransport().RoundTrip(fbReq); ferr == nil {
				fallbackHitCount.Add(1)
				debugLogf("[proxy-server] bypass rule matched for %s -> forwarded via upstream proxy (%s)", targetHost, GetFallbackProxy())
				resp, err = resp2, nil
			}
		}
		if resp == nil && err == nil {
			resp, err = roundTripFn(upReq, "auto", opts.IPMode)
		}
		if resp != nil && err == nil {
			debugLogf("[proxy-server] %s %s %s -> %s (%s, %v)", clientIP, r.Method, reqPath, targetHost, resp.Status, time.Since(start))
		}
		// 直连/分片/SNI/ECH 全失败时无感逃逸到上游兜底代理（与 PAC 主线同一规则、同一开关）。
		// 重放 body：用缓冲的 bodyReplay 克隆一份新请求，绝不复用已消费完 body 的 upReq。
		canFallback := cloudflare_ech.IsAllModesFailed(err) || strings.EqualFold(scheme, "http")
		if err != nil && !isDirectBypassed && canFallback && !cloudflare_ech.IsCertError(err) && !errors.Is(err, context.Canceled) && !isClientGone(r) {
			if fbTransport := getFallbackTransport(); fbTransport != nil {
				fbReq := upReq.Clone(reqCtx)
				attachReplayBody(fbReq, bodyReplay)
				if resp2, ferr := fbTransport.RoundTrip(fbReq); ferr == nil {
					fallbackHitCount.Add(1)
					log.Printf("[proxy-server] upstream failed for %s (%v), fell back to upstream proxy (%s)", targetHost, err, GetFallbackProxy())
					resp, err = resp2, nil
				}
			}
		}
		if err != nil {
			if isClientGone(r) {
				return
			}
			log.Printf("[proxy-server] upstream request failed (%s): %v", targetHost, err)
			http.Error(w, "Proxy Error: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer func() {
			if resp != nil && resp.Body != nil {
				resp.Body.Close()
			}
		}()

		clientScheme := "http"
		if r.TLS != nil {
			clientScheme = "https"
		}
		if p := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); p != "" {
			clientScheme = p
		}

		for k, vs := range resp.Header {
			if isProxyHopByHop(k) || isOriginServerHeader(k) {
				continue
			}
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}

		// 3xx：把 Location 重写为仍经本出口访问，避免裸重定向跳出代理（对齐 api-pack 行为）。
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			if loc := resp.Header.Get("Location"); loc != "" {
				w.Header().Set("Location", rewriteProxyLocation(loc, r.Host, clientScheme, targetHost, scheme, reqPath, targetQuery, referer, origin, cookieHeader))
			}
		}

		w.Header().Set("X-Proxy-Status", "success")
		w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
		w.Header().Set("Timing-Allow-Origin", "*")

		w.WriteHeader(resp.StatusCode)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.Copy(w, resp.Body)
	})
}

// rewriteProxyLocation 把上游 3xx 的 Location 改写为经由 -proxy-server 出口访问的 URL。
// 代理专用参数（proxy_host 等）在重定向目标里按需重建，其余 query 原样保留。
func rewriteProxyLocation(location, proxyHost, clientScheme, curHost, curScheme, curPath, curQuery, referer, origin, cookieHeader string) string {
	ref, err := url.Parse(strings.TrimSpace(location))
	if err != nil {
		return location
	}
	base := &url.URL{Scheme: curScheme, Host: curHost, Path: curPath, RawQuery: curQuery}
	if ref.Scheme == "" && ref.Host != "" {
		base.Scheme = clientScheme
	}
	resolved := base.ResolveReference(ref)

	targetHost := resolved.Host
	if targetHost == "" {
		targetHost = curHost
	}
	targetScheme := resolved.Scheme
	if targetScheme == "" {
		targetScheme = clientScheme
	}
	if targetScheme != "http" && targetScheme != "https" {
		targetScheme = "https"
	}

	q := url.Values{}
	for k, vs := range resolved.Query() {
		if strings.HasPrefix(strings.ToLower(k), "proxy_") || strings.EqualFold(k, "params") {
			continue
		}
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	q.Set("proxy_host", targetHost)
	q.Set("proxy_scheme", targetScheme)
	if referer != "" {
		q.Set("proxy_referer", referer)
	}
	if origin != "" {
		q.Set("proxy_origin", origin)
	}
	if cookieHeader != "" {
		q.Set("proxy_cookie", cookieHeader)
	}

	out := &url.URL{Scheme: clientScheme, Host: proxyHost, Path: resolved.Path, RawQuery: q.Encode(), Fragment: resolved.Fragment}
	return out.String()
}

// isLoopbackListenAddr 判断监听地址是否只绑定回环接口：
// localhost、127.0.0.0/8、::1 视为回环；":8080"、0.0.0.0:8080、局域网/公网地址均非回环。
func isLoopbackListenAddr(addr string) bool {
	s := strings.TrimSpace(addr)
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = strings.Trim(s, "[]")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ServeProxyServer 在独立端口上启动 api-pack proxy_host 兼容出口（明文 HTTP + CONNECT）。
// 返回 *http.Server 供 Shutdown/Close 统一收口；addr 为空时不启动并返回 (nil, nil)。
func ServeProxyServer(opts ProxyServerOptions) (*http.Server, net.Listener, error) {
	addr := strings.TrimSpace(opts.Addr)
	if addr == "" {
		return nil, nil, nil
	}
	if netdial.IsPort443(addr) {
		return nil, nil, fmt.Errorf("proxy-server exit refuses to listen on port 443 (%s)", addr)
	}
	// 安全边界：该出口按设计回显任意 Origin（api-pack 兼容），且支持无凭据 CONNECT。
	// 监听非回环地址时必须启用 -token 或 -user/-pass，否则等于把本机代理开放给同网段/公网。
	if !isLoopbackListenAddr(addr) && (opts.Auth == nil || !opts.Auth.Enabled()) {
		return nil, nil, fmt.Errorf("proxy-server refuses to listen on non-loopback address %q without authentication (set -token or -user/-pass)", addr)
	}

	handler := newProxyServerHandler(opts)
	topHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer logger.RecoverAndLog("ProxyServerTop", nil)
		if r.Method == http.MethodConnect {
			handleProxyServerConnect(w, r, opts)
			return
		}
		handler.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Handler:           topHandler,
		ReadHeaderTimeout: proxyServerReadHeaderTimeout,
		IdleTimeout:       proxyServerIdleTimeout,
	}
	network := "tcp"
	if strings.HasPrefix(addr, "127.0.0.1") {
		network = "tcp4"
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen proxy-server on %s: %w", addr, err)
	}
	log.Printf("[proxy-server] api-pack proxy_host compatible exit listening on %s (all upstream via fragment/sni/ech)", ln.Addr().String())
	SafeGo("ProxyServer-Serve", func() {
		if serr := srv.Serve(ln); serr != nil && serr != http.ErrServerClosed {
			RecordFatalError("ProxyServer-Serve", serr)
		}
	})
	return srv, ln, nil
}

// handleProxyServerConnect 在 -proxy-server 出口上提供可选的 CONNECT 隧道，
// 供愿意装 CA / 走原始端口的客户端使用；上游建连仍走 ech 的 DoH+uTLS 分片路径。
func handleProxyServerConnect(w http.ResponseWriter, r *http.Request, opts ProxyServerOptions) {
	if opts.Auth != nil && opts.Auth.Enabled() {
		clientIP, _, _ := net.SplitHostPort(r.RemoteAddr)
		if clientIP == "" {
			clientIP = r.RemoteAddr
		}
		if ok, err := opts.Auth.Check(r, clientIP); err != nil || !ok {
			w.Header().Set("Proxy-Authenticate", `Basic realm="ech-proxy"`)
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
	}
	host, portStr, err := parseConnectTarget(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !opts.AllowPrivateTargets && isPrivateConnectTarget(host) {
		http.Error(w, "connect to private/loopback target is forbidden", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "HTTP version does not support hijacking for CONNECT", http.StatusHTTPVersionNotSupported)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	ipMode := opts.IPMode
	if ipMode == "" {
		ipMode = cloudflare_ech.GetIPMode()
	}
	upConn, dialErr := dialConnectFn(r.Context(), host, portStr, ipMode)
	if dialErr != nil {
		writeConnectError(clientConn, http.StatusBadGateway, "Bad Gateway: "+dialErr.Error())
		_ = clientConn.Close()
		return
	}
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = upConn.Close()
		_ = clientConn.Close()
		return
	}
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		pipelined := make([]byte, clientBuf.Reader.Buffered())
		if n, _ := io.ReadFull(clientBuf.Reader, pipelined); n > 0 {
			if _, werr := upConn.Write(pipelined[:n]); werr != nil {
				_ = upConn.Close()
				_ = clientConn.Close()
				return
			}
		}
	}
	logger.SafeGo("ProxyServer-CONNECT-Relay", func() {
		relay(newDeadlineConn(clientConn, DefaultTunnelIdleTimeout), newDeadlineConn(upConn, DefaultTunnelIdleTimeout))
	})
}

// isPrivateConnectTarget 复用 netdial 的私有/保留地址判定（CONNECT SSRF 边界同源）。
func isPrivateConnectTarget(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return netdial.IsPrivateOrReservedIP(ip)
	}
	return false
}

// isOriginServerHeader 判断是否为源站专属、不应向下游透传的响应头。
func isOriginServerHeader(key string) bool {
	switch http.CanonicalHeaderKey(key) {
	case "Strict-Transport-Security", "Content-Security-Policy", "Public-Key-Pins",
		"Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy",
		"Cross-Origin-Resource-Policy", "Permissions-Policy", "X-Frame-Options",
		"X-Content-Type-Options", "X-Xss-Protection", "Report-To", "NEL":
		return true
	}
	return false
}

func isClientGone(r *http.Request) bool {
	return r.Context().Err() != nil
}

// isResponseWritten 探测响应是否已开始写出，避免 panic 兜底时重复写状态行。
// 标准 http.ResponseWriter 不导出该标志，仅当底层实现（如 gin）暴露时才准确。
func isResponseWritten(w http.ResponseWriter) bool {
	type written interface{ Written() bool }
	if ww, ok := w.(written); ok {
		return ww.Written()
	}
	return true
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
