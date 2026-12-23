package echproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/config"
	"github.com/Hana-ame/ech-proxy/echproxy/cookie"
	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/logger"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"github.com/Hana-ame/ech-proxy/echproxy/rewrite"
	"github.com/gin-gonic/gin"
)

var Debug bool

var streamBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func debugLogf(format string, args ...any) {
	if Debug {
		log.Printf(format, args...)
	}
}

const (
	writeTimeout        = 30 * time.Minute
	maxSelfRedirectHops = 3
	maxBufferedReqBody  = 1 << 20
	forceCertQueryParam = "__ech_proxy_force_cert__"
)

var roundTripFn = cloudflare_ech.RoundTrip

func ModeName(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "sni":
		return "SNI Camouflage (DoH + Fake SNI + Cert Check)"
	case "fragment", "bypass", "gfw":
		return "GFW Bypass (DoH + TLS ClientHello Fragment + Cert Check)"
	case "direct":
		return "Direct (TLS Cert Check)"
	case "auto":
		return "Auto (DoH + SNI / ECH / Fragment + Cert Check)"
	default:
		return "Cloudflare ECH (DoH + ECH + Cert Check)"
	}
}

// isDocumentNavigation 判断请求是否为浏览器主文档或 iframe 页面导航请求。
func isDocumentNavigation(req *http.Request) bool {
	if req == nil || req.Method != http.MethodGet {
		return false
	}
	dest := strings.ToLower(strings.TrimSpace(req.Header.Get("Sec-Fetch-Dest")))
	mode := strings.ToLower(strings.TrimSpace(req.Header.Get("Sec-Fetch-Mode")))
	if dest == "document" || dest == "iframe" || mode == "navigate" {
		return true
	}
	accept := strings.ToLower(req.Header.Get("Accept"))
	return strings.Contains(accept, "text/html") || strings.Contains(accept, "application/xhtml+xml")
}

// isClientForceRefresh 判断客户端请求是否显式指示忽略/绕过本地缓存（如 Ctrl+F5 强制刷新）。
func isClientForceRefresh(req *http.Request) bool {
	if req == nil {
		return false
	}
	cc := strings.ToLower(req.Header.Get("Cache-Control"))
	pragma := strings.ToLower(req.Header.Get("Pragma"))
	return strings.Contains(cc, "no-cache") || strings.Contains(pragma, "no-cache") || strings.Contains(cc, "max-age=0")
}

// hasConditionalHeaders 判断客户端原始请求是否携带了条件缓存校验头。
func hasConditionalHeaders(h http.Header) bool {
	return h.Get("If-None-Match") != "" ||
		h.Get("If-Modified-Since") != "" ||
		h.Get("If-Match") != "" ||
		h.Get("If-Unmodified-Since") != "" ||
		h.Get("If-Range") != ""
}

// stripConditionalHeaders 剥离请求中的条件缓存头，强制上游返回完整响应体而非 304。
func stripConditionalHeaders(h http.Header) {
	h.Del("If-None-Match")
	h.Del("If-Modified-Since")
	h.Del("If-Match")
	h.Del("If-Unmodified-Since")
	h.Del("If-Range")
}

func ProxyHandler(upstreams config.UpstreamMap, blockedHosts []string) gin.HandlerFunc {
	return ProxyHandlerWithOptions(upstreams, blockedHosts, nil, nil)
}

func ProxyHandlerWithAuth(upstreams config.UpstreamMap, blockedHosts []string, auth *AuthConfig) gin.HandlerFunc {
	return ProxyHandlerWithOptions(upstreams, blockedHosts, auth, nil)
}

func ProxyHandlerWithOptions(upstreams config.UpstreamMap, blockedHosts []string, auth *AuthConfig, adScript *rewrite.AdScriptManager) gin.HandlerFunc {
	return ProxyHandlerWithConfig(&config.Config{
		Upstreams:    upstreams,
		BlockedHosts: append([]string(nil), blockedHosts...),
	}, auth, adScript)
}

func attachReplayBody(req *http.Request, bodyReplay []byte) {
	if req == nil || bodyReplay == nil {
		return
	}
	req.Body = io.NopCloser(bytes.NewReader(bodyReplay))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bodyReplay)), nil
	}
}

func ProxyHandlerWithConfig(cfg *config.Config, auth *AuthConfig, adScript *rewrite.AdScriptManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		defer logger.RecoverAndLog("ProxyHandler", func(r any, _ []byte) {
			if r == http.ErrAbortHandler {
				panic(http.ErrAbortHandler)
			}
			if !c.Writer.Written() {
				c.String(http.StatusInternalServerError, "internal proxy error")
			}
		})

		start := time.Now()
		clientIP := c.ClientIP()
		host := netdial.CleanHost(c.Request.Host)
		reqPort := netdial.ExtractPort(c.Request.Host)
		origDomainMode := config.IsOriginalDomainMode(host)

		if auth != nil && auth.Enabled() {
			ok, err := auth.Check(c.Request, clientIP)
			if errors.Is(err, ErrAuthRateLimited) {
				if !origDomainMode {
					rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
				}
				c.String(http.StatusTooManyRequests, "too many authentication failures")
				return
			}
			if !ok {
				if !origDomainMode {
					rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
				}
				c.Header("WWW-Authenticate", `Basic realm="ech-proxy"`)
				c.String(http.StatusUnauthorized, "authentication required")
				return
			}
		}

		// upstream.json 严格只与 8443 门户方案有关：
		// 在 PAC 主线方案下（adScript != nil），非 *.l.moonchan.xyz 原域名完全不耦合 upstream.json。
		var upstreams config.UpstreamMap
		var blocked []string
		if adScript == nil || config.IsPortalDomain(host) {
			upstreams, blocked = cfg.Snapshot()
		}

		uc, ok := config.Resolve(upstreams, host)
		if !ok {
			if !origDomainMode {
				rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
			}
			c.String(http.StatusBadGateway, "no upstream for host: %s", host)
			return
		}

		// PAC / 443 原域名模式下完全透传，不构建响应重写器（仅 8443 门户域名启用重写器）
		var rewriter func([]byte, string) []byte
		if !origDomainMode && (len(upstreams) > 0 || len(blocked) > 0) {
			ucForRewrite := uc
			if ucForRewrite.Wildcard == nil && len(upstreams) > 0 {
				ucForRewrite.Wildcard = config.InheritWildcard(upstreams, host)
			}
			rewriter = rewrite.BuildEntryRewriterForHost(host, ucForRewrite, blocked)
		}

		clientSentPlainHTTP := c.Request.TLS == nil &&
			(strings.HasPrefix(strings.ToLower(c.Request.RequestURI), "http://") ||
				strings.EqualFold(c.Request.URL.Scheme, "http") ||
				reqPort == "80")

		targetScheme := "https"
		if clientSentPlainHTTP && reqPort != "" && reqPort != "80" && reqPort != "443" && origDomainMode {
			targetScheme = "http"
		}

		var bodyReplay []byte
		if c.Request.Body != nil && c.Request.ContentLength >= 0 && c.Request.ContentLength <= maxBufferedReqBody {
			if b, rerr := io.ReadAll(io.LimitReader(c.Request.Body, maxBufferedReqBody+1)); rerr == nil && len(b) <= maxBufferedReqBody {
				bodyReplay = b
				c.Request.Body = io.NopCloser(bytes.NewReader(bodyReplay))
			}
		}

		outReq, err := buildUpstreamRequestWithScheme(c, uc, targetScheme, reqPort)
		if err != nil {
			if !origDomainMode {
				rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
			}
			c.String(http.StatusInternalServerError, "create request: %v", err)
			return
		}
		attachReplayBody(outReq, bodyReplay)

		isDirectBypassed := (adScript != nil && adScript.IsDirectBypassed(host, uc.Host)) ||
			matchDomainSuffixList(normalizeRouteHost(host), GetManualDirectDomains()) ||
			matchDomainSuffixList(normalizeRouteHost(uc.Host), GetManualDirectDomains())
		isProxyBypassed := (adScript != nil && adScript.IsBypassed(host, uc.Host)) ||
			matchDomainSuffixList(normalizeRouteHost(host), GetManualBypassDomains()) ||
			matchDomainSuffixList(normalizeRouteHost(uc.Host), GetManualBypassDomains())
		var resp *http.Response
		if isDirectBypassed {
			// 国内网银/支付、系统更新、OCSP/CRL 及用户直连规则：直接走 direct，绝不走上游全局代理消耗流量。
			resp, err = roundTripFn(outReq, "direct", uc.IPMode)
		} else if isProxyBypassed {
			if fbTransport := getFallbackTransport(); fbTransport != nil {
				resp, err = fbTransport.RoundTrip(outReq)
				if err == nil {
					fallbackHitCount.Add(1)
					debugLogf("[%s] Bypass rule matched for %s -> forwarded directly to upstream proxy (%s)", clientIP, uc.Host, GetFallbackProxy())
				}
			} else {
				resp, err = roundTripFn(outReq, uc.Mode, uc.IPMode)
			}
		} else {
			resp, err = roundTripFn(outReq, uc.Mode, uc.IPMode)
		}
		if err != nil && clientSentPlainHTTP && targetScheme == "https" && !cloudflare_ech.IsCertError(err) && origDomainMode {
			if bodyReplay != nil {
				c.Request.Body = io.NopCloser(bytes.NewReader(bodyReplay))
			}
			if httpReq, herr := buildUpstreamRequestWithScheme(c, uc, "http", reqPort); herr == nil {
				attachReplayBody(httpReq, bodyReplay)
				if httpResp, herr2 := roundTripFn(httpReq, uc.Mode, uc.IPMode); herr2 == nil {
					outReq, resp, err = httpReq, httpResp, nil
					targetScheme = "http"
				}
			}
		}

		// 仅在 HTTPS 已完整尝试完 direct/fragment/sni/ech 全部通道均失败（IsAllModesFailed），
		// 或明文 HTTP 直连失败时，才允许转交上游全局代理，防止未穷尽本地通道就误判回退。
		canFallback := cloudflare_ech.IsAllModesFailed(err) || strings.EqualFold(targetScheme, "http")
		if err != nil && !isDirectBypassed && canFallback && !cloudflare_ech.IsCertError(err) && !errors.Is(err, context.Canceled) && (c.Request.Context().Err() == nil) {
			if fbTransport := getFallbackTransport(); fbTransport != nil {
				if bodyReplay != nil {
					c.Request.Body = io.NopCloser(bytes.NewReader(bodyReplay))
				}
				if fbReq, herr := buildUpstreamRequestWithScheme(c, uc, targetScheme, reqPort); herr == nil {
					attachReplayBody(fbReq, bodyReplay)
					if fbResp, fberr := fbTransport.RoundTrip(fbReq); fberr == nil {
						fallbackHitCount.Add(1)
						log.Printf("[%s] Direct/Frag/SNI/ECH all failed for %s (%v), seamlessly fell back to upstream proxy (%s)", clientIP, uc.Host, err, GetFallbackProxy())
						outReq, resp, err = fbReq, fbResp, nil
					}
				}
			}
		}

		reqPath := strings.ToLower(c.Request.URL.Path)
		isSourceMap := strings.HasSuffix(reqPath, ".js.map") || strings.HasSuffix(reqPath, ".css.map") || strings.HasSuffix(reqPath, ".map")
		if isSourceMap && (err != nil || (resp != nil && resp.StatusCode >= 400)) {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if !origDomainMode {
				rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
			}
			c.Header("Content-Type", "application/json; charset=utf-8")
			c.Header("Cache-Control", "public, max-age=86400")
			c.String(http.StatusOK, `{"version":3,"sources":[],"mappings":""}`)
			return
		}

		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
				(c.Request.Context().Err() != nil && (errors.Is(c.Request.Context().Err(), context.Canceled) || errors.Is(c.Request.Context().Err(), context.DeadlineExceeded))) ||
				strings.Contains(strings.ToLower(err.Error()), "context canceled") {
				// 客户端主动断开/取消请求（如浏览器切页、图片预取取消或滚动离开可视区），属于正常客户端生命周期，无需向日志刷屏假报警
				debugLogf("[%s] Client canceled request (%s): %v", clientIP, uc.Host, err)
				return
			}
			log.Printf("[%s] Upstream request failed (%s): %v", clientIP, uc.Host, err)
			if !origDomainMode {
				rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
			}
			if renderCertWarningIfMatch(c, uc.Host, err) {
				return
			}
			c.String(http.StatusBadGateway, "upstream: %v", err)
			return
		}
		defer func() {
			if resp != nil && resp.Body != nil {
				resp.Body.Close()
			}
		}()

		// PAC / 443 原域名模式下不写入内存 CookieJar，完全由浏览器自主存储与管理 Cookie
		if !origDomainMode {
			cookie.DefaultJar.SaveResponseCookies(uc.Host, resp)
		}
		debugLogf("[%s] %s %s -> %s (%s, %v)", clientIP, c.Request.Method, c.Request.URL.Path, uc.Host, resp.Status, time.Since(start))

		port := reqPort
		cookieDomain := uc.CookieDomain
		if cookieDomain == "" {
			cookieDomain = host
		}
		effectiveRewriter := rewriter
		if origDomainMode {
			effectiveRewriter = nil
		}
		prepareResponseHeaders(c.Writer.Header(), resp.Header, uc, cookieDomain, c.Request, effectiveRewriter, port)

		// PAC / 443 原域名模式下完全透传上游 3xx 重定向，仅 8443 门户模式执行内部自我重定向熔断
		if !origDomainMode {
			for hop := 0; hop < maxSelfRedirectHops && resp.StatusCode/100 == 3; hop++ {
				loc := c.Writer.Header().Get("Location")
				if loc == "" || !isSelfRedirect(loc, c.Request) {
					break
				}
				nextResp, ok := followSelfRedirect(c, outReq, resp, uc)
				if !ok {
					break
				}
				_ = resp.Body.Close()
				resp = nextResp
				outReq = nextResp.Request
				cookie.DefaultJar.SaveResponseCookies(resp.Request.Host, resp)
				clearHeaders(c.Writer.Header())
				prepareResponseHeaders(c.Writer.Header(), resp.Header, uc, cookieDomain, c.Request, effectiveRewriter, port)
			}
		}

		// 防御「孤儿 304」白屏：
		// 若上游返回 304 Not Modified，但浏览器并未发送任何条件请求头（浏览器本地根本无缓存导致页面全白），
		// 自动剥离条件请求头并附加 Cache-Control: no-cache 向上游重拉一次完整的 200 OK 响应。
		if resp.StatusCode == http.StatusNotModified && !hasConditionalHeaders(c.Request.Header) {
			if retryReq, rerr := buildUpstreamRequestWithScheme(c, uc, targetScheme, reqPort); rerr == nil {
				attachReplayBody(retryReq, bodyReplay)
				stripConditionalHeaders(retryReq.Header)
				retryReq.Header.Set("Cache-Control", "no-cache")
				retryReq.Header.Set("Pragma", "no-cache")
				if retryResp, rerr2 := roundTripFn(retryReq, uc.Mode, uc.IPMode); rerr2 == nil && retryResp != nil {
					_ = resp.Body.Close()
					resp = retryResp
					outReq = retryReq
					if !origDomainMode {
						cookie.DefaultJar.SaveResponseCookies(uc.Host, resp)
					}
					clearHeaders(c.Writer.Header())
					prepareResponseHeaders(c.Writer.Header(), resp.Header, uc, cookieDomain, c.Request, effectiveRewriter, port)
				}
			}
		}

		if uc.SWInject && config.IsPortalDomain(host) && c.Request.URL.Path == "/sw.js" && !rewrite.IsJavascriptResponse(resp) {
			c.Writer.Header().Del("Content-Length")
			c.Writer.Header().Set("Content-Type", "application/javascript")
			c.Writer.WriteHeader(http.StatusOK)
			_, _ = c.Writer.Write([]byte(rewrite.GenerateServiceWorkerJS(upstreams, indexHost, port, blocked)))
			return
		}

		sendResponseBody(c, host, uc, resp, effectiveRewriter, port, adScript)
	}
}

func buildUpstreamRequestWithScheme(c *gin.Context, uc config.UpstreamConfig, scheme, reqPort string) (*http.Request, error) {
	if scheme == "" {
		scheme = "https"
	}
	reqURI := c.Request.RequestURI
	if reqURI == "" {
		reqURI = c.Request.URL.RequestURI()
	} else if strings.HasPrefix(strings.ToLower(reqURI), "http://") || strings.HasPrefix(strings.ToLower(reqURI), "https://") {
		if u, err := url.ParseRequestURI(reqURI); err == nil {
			reqURI = u.RequestURI()
		}
	}
	if !strings.HasPrefix(reqURI, "/") {
		reqURI = "/" + reqURI
	}

	reqCtx := cloudflare_ech.WithSNIServerName(c.Request.Context(), uc.SNIServerName)
	reqURI, forceCert := consumeForceCertParam(reqURI, uc.Host)
	if forceCert {
		reqCtx = cloudflare_ech.WithAllowBadCert(reqCtx)
	}

	targetHost := uc.Host
	// 原域名模式下 reqPort 是客户端真实要访问的上游端口：HTTPS 非标端口（2053/2083/2087/
	// 2096/8443 等，正是 isMITMCapablePort 认可做 MITM 的那批）必须保留，否则请求被悄悄
	// 改发到默认 443 而失败。早期实现只对 scheme=="http" 生效，漏掉了 https 非标端口。
	// 门户模式下 reqPort 是代理自身监听端口，绝不能拼到上游地址上。
	if config.IsOriginalDomainMode(c.Request.Host) &&
		reqPort != "" && reqPort != "80" && reqPort != "443" && !strings.Contains(targetHost, ":") {
		targetHost = net.JoinHostPort(targetHost, reqPort)
	}

	outReq, err := http.NewRequestWithContext(reqCtx, c.Request.Method, scheme+"://"+targetHost+reqURI, c.Request.Body)
	if err != nil {
		return nil, err
	}

	origDomainMode := config.IsOriginalDomainMode(c.Request.Host)
	if origDomainMode {
		// PAC / 443 原域名模式：完全透传客户端请求头（含原始 Cookie 头、CORS 预检头、安全头等），不经过内存 CookieJar 拦截重排
		rewrite.CopyRawHeaders(outReq.Header, c.Request.Header)
	} else {
		cookie.DefaultJar.SaveClientCookies(uc.Host, c.Request)
		rewrite.CopyHeaders(outReq.Header, c.Request.Header)
	}
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authenticate")
	outReq.Header.Del("Proxy-Authorization")

	// 仅当客户端主动发起强制刷新（Cache-Control: no-cache / Pragma: no-cache）时，剥离条件缓存头；
	// 正常浏览导航保留 If-None-Match / If-Modified-Since，允许毫秒级 304 命中浏览器本地缓存，大幅提升浏览速度。
	if isClientForceRefresh(c.Request) {
		stripConditionalHeaders(outReq.Header)
	}

	if _, ok := uc.Headers["X-Forwarded-For"]; !ok {
		outReq.Header.Del("X-Forwarded-For")
	}
	if _, ok := uc.Headers["X-Forwarded-Proto"]; !ok {
		outReq.Header.Del("X-Forwarded-Proto")
	}
	if !origDomainMode {
		if uc.Referer != "" {
			outReq.Header.Set("Referer", uc.Referer)
		}
		rewrite.ApplyHeaderRules(outReq.Header, uc.Headers, true, c.Request)
	}

	outReq.Host = targetHost
	outReq.ContentLength = c.Request.ContentLength

	if !origDomainMode {
		fixedCookie := cookie.ReadFixedCookie(uc.Cookie, uc.CookieFile)
		if fixedCookie != "" {
			cookie.DefaultJar.Seed(uc.Host, fixedCookie)
		}
		cookie.DefaultJar.ApplyToRequestWithPriority(uc.Host, outReq, fixedCookie, uc.CookiePriority)
	}
	return outReq, nil
}

func consumeForceCertParam(reqURI, upstreamHost string) (string, bool) {
	approved := forceCerts.isApproved(upstreamHost)
	if !strings.Contains(reqURI, forceCertQueryParam) {
		return reqURI, approved
	}
	u, err := url.ParseRequestURI(reqURI)
	if err != nil {
		return reqURI, approved
	}
	q := u.Query()
	tok := q.Get(forceCertQueryParam)
	if tok == "" {
		return reqURI, approved
	}
	q.Del(forceCertQueryParam)
	u.RawQuery = q.Encode()
	cleaned := u.RequestURI()
	if forceCerts.consume(upstreamHost, tok) {
		return cleaned, true
	}
	return cleaned, approved
}
