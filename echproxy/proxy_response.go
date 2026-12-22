package echproxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/config"
	"github.com/Hana-ame/ech-proxy/echproxy/cookie"
	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/rewrite"
	"github.com/gin-gonic/gin"
)

func prepareResponseHeaders(dst, src http.Header, uc config.UpstreamConfig, cookieDomain string, req *http.Request, rewriter func([]byte, string) []byte, port string) {
	origDomainMode := req != nil && config.IsOriginalDomainMode(req.Host)
	if origDomainMode {
		// PAC / 443 原域名模式：100% 原样透传上游响应头（保留原始 Set-Cookie Domain、Location 重定向、CSP、CORS、ETag、Vary 等）
		rewrite.CopyRawHeaders(dst, src)
		return
	}
	rewrite.CopyHeaders(dst, src)
	httpMode := req.TLS == nil && !strings.EqualFold(req.URL.Scheme, "https")
	cookie.RewriteSetCookieHeaders(dst, cookieDomain, httpMode)
	rewrite.ApplyHeaderRules(dst, uc.ResponseHeaders, false, nil)
	if rewriter != nil {
		rewrite.RewriteRedirectHeaders(dst, rewriter, port)
	}
	ct := strings.ToLower(src.Get("Content-Type"))
	if rewriter != nil && rewrite.IsTextContent(ct) {
		dst.Del("ETag")
		dst.Del("Last-Modified")
	}
	rewrite.ApplyCORSHeaders(dst, req)
}

func isSelfRedirect(rewrittenLoc string, clientReq *http.Request) bool {
	u, err := url.Parse(rewrittenLoc)
	if err != nil {
		return false
	}
	reqPath := clientReq.URL.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	locPath := u.RequestURI()
	if locPath == "" {
		locPath = "/"
	}
	return (u.Host == "" || strings.EqualFold(u.Host, clientReq.Host)) && locPath == reqPath
}

func followSelfRedirect(c *gin.Context, outReq *http.Request, resp *http.Response, uc config.UpstreamConfig) (*http.Response, bool) {
	rawTarget, err := outReq.URL.Parse(resp.Header.Get("Location"))
	if err != nil || rawTarget.Host == "" {
		return nil, false
	}
	if rawTarget.Scheme == "http" {
		rawTarget.Scheme = "https"
	}
	method := c.Request.Method
	if resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
		if method != http.MethodGet && method != http.MethodHead {
			method = http.MethodGet
		}
	}
	reqCtx := cloudflare_ech.WithSNIServerName(c.Request.Context(), uc.SNIServerName)
	nextReq, err := http.NewRequestWithContext(reqCtx, method, rawTarget.String(), nil)
	if err != nil {
		return nil, false
	}
	rewrite.CopyHeaders(nextReq.Header, outReq.Header)
	stripConditionalHeaders(nextReq.Header)
	nextReq.Host = rawTarget.Host
	cookie.DefaultJar.ApplyToRequestWithPriority(rawTarget.Host, nextReq, cookie.ReadFixedCookie(uc.Cookie, uc.CookieFile), uc.CookiePriority)
	nextResp, err := roundTripFn(nextReq, uc.Mode, uc.IPMode)
	if err != nil {
		return nil, false
	}
	nextResp.Request = nextReq
	return nextResp, true
}

func clearHeaders(h http.Header) {
	for k := range h {
		delete(h, k)
	}
}

func needsBodyRewrite(c *gin.Context, requestHost string, uc config.UpstreamConfig, resp *http.Response, rewriter func([]byte, string) []byte, adScript *rewrite.AdScriptManager) bool {
	// PAC / 443 原域名模式下永不缓冲或改写响应体，一律走流式直传
	if config.IsOriginalDomainMode(requestHost) {
		return false
	}
	if c.Request.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified ||
		(resp.StatusCode >= 100 && resp.StatusCode < 200) {
		return false
	}
	if resp.ContentLength > rewrite.MaxRewriteSize {
		return false
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	isHTML := strings.Contains(contentType, "text/html")

	// 1. 显式配置了重写器（如 8443 门户模式下的 URL 映射）且为文本
	if rewriter != nil && rewrite.IsTextContent(contentType) {
		return true
	}

	// 2. 门户域下的 ServiceWorker 注册脚本注入
	if isHTML && uc.SWInject && config.IsPortalDomain(requestHost) {
		return true
	}

	return false
}

func sendResponseBody(c *gin.Context, requestHost string, uc config.UpstreamConfig, resp *http.Response, rewriter func([]byte, string) []byte, port string, adScript *rewrite.AdScriptManager) {
	if c.Request.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified ||
		(resp.StatusCode >= 100 && resp.StatusCode < 200) {
		c.Status(resp.StatusCode)
		c.Writer.WriteHeaderNow()
		return
	}

	rc := http.NewResponseController(c.Writer)

	// PAC / 443 原域名模式及无需改写的请求，一律直接流式传输给客户端（首包预读校验防止 0 字节断流被当成 200 缓存）
	if !needsBodyRewrite(c, requestHost, uc, resp, rewriter, adScript) {
		streamRemainingBody(c, rc, resp)
		return
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, rewrite.MaxRewriteSize+1))
	if err != nil && len(body) == 0 {
		clearHeaders(c.Writer.Header())
		rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
		c.Header("Cache-Control", "no-store, no-cache, must-revalidate")
		c.String(http.StatusBadGateway, "upstream body read failed: %v", err)
		return
	}
	if err != nil || len(body) > rewrite.MaxRewriteSize {
		c.Status(resp.StatusCode)
		if len(body) > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
			if _, werr := c.Writer.Write(body); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
		bufPtr := streamBufPool.Get().(*[]byte)
		defer streamBufPool.Put(bufPtr)
		streamRemainingBodyWithBuf(c, rc, resp.Body, *bufPtr)
		return
	}

	origEnc := resp.Header.Get("Content-Encoding")
	plain, derr := rewrite.DecompressBody(body, origEnc)
	if derr != nil {
		if len(body) == 0 && resp.ContentLength != 0 {
			clearHeaders(c.Writer.Header())
			rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
			c.Header("Cache-Control", "no-store, no-cache, must-revalidate")
			c.String(http.StatusBadGateway, "upstream empty compressed body")
			return
		}
		c.Writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
		c.Status(resp.StatusCode)
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		_, _ = c.Writer.Write(body)
		return
	}

	if rewriter != nil {
		plain = rewriter(plain, port)
	}

	isHTML := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
	if isHTML && uc.SWInject && config.IsPortalDomain(requestHost) && !bytes.Contains(plain, []byte("serviceWorker")) {
		reg := []byte(`<script>navigator.serviceWorker.register('/sw.js').catch(function(){})</script>`)
		if idx := bytes.Index(plain, []byte("</head>")); idx >= 0 {
			plain = append(plain[:idx], append(reg, plain[idx:]...)...)
		} else {
			plain = append(plain, reg...)
		}
	}

	c.Writer.Header().Del("Content-Encoding")
	if compressed, enc := rewrite.CompressBody(plain, origEnc, c.Request.Header.Get("Accept-Encoding")); enc != "" {
		plain = compressed
		c.Writer.Header().Set("Content-Encoding", enc)
	}
	c.Writer.Header().Set("Content-Length", strconv.Itoa(len(plain)))
	c.Status(resp.StatusCode)
	_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, _ = c.Writer.Write(plain)
}

func streamRemainingBody(c *gin.Context, rc *http.ResponseController, resp *http.Response) {
	bufPtr := streamBufPool.Get().(*[]byte)
	defer streamBufPool.Put(bufPtr)
	buf := *bufPtr

	n, rerr := resp.Body.Read(buf)
	if n == 0 && rerr != nil && !errors.Is(rerr, io.EOF) {
		clearHeaders(c.Writer.Header())
		if !config.IsOriginalDomainMode(c.Request.Host) {
			rewrite.ApplyCORSHeaders(c.Writer.Header(), c.Request)
		}
		c.Header("Cache-Control", "no-store, no-cache, must-revalidate")
		c.String(http.StatusBadGateway, "upstream stream aborted before first byte: %v", rerr)
		return
	}

	c.Status(resp.StatusCode)
	if n > 0 {
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, werr := c.Writer.Write(buf[:n]); werr != nil {
			return
		}
		if f, ok := c.Writer.(http.Flusher); ok {
			f.Flush()
		}
	}
	if rerr != nil {
		return
	}
	streamRemainingBodyWithBuf(c, rc, resp.Body, buf)
}

func streamRemainingBodyWithBuf(c *gin.Context, rc *http.ResponseController, body io.Reader, buf []byte) {
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
			if _, werr := c.Writer.Write(buf[:n]); werr != nil {
				break
			}
			if f, ok := c.Writer.(http.Flusher); ok {
				f.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
}
