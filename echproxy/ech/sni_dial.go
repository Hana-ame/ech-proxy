package cloudflare_ech

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// stripECHGrease 移除 uTLS 预设指纹内置的 GREASE ECH（TLS 扩展 0xfe0d）扩展。
// 部分网络路径会对任何携带 0xfe0d 的 ClientHello 直接回 RST（即使并未启用真实 ECH），
// 而 HelloChrome_120 预设自带 BoringGREASEECH，会让伪装 SNI / 空 SNI 通道在握手第一步
// 就被瞬间重置。去掉该扩展后 Chrome 指纹其余字段保持不变，握手可正常完成。
// 注意：真实 ECH 通道（EncryptedClientHelloConfigList 非空）不走这里，必须保留 0xfe0d。
func stripECHGrease(uConn *utls.UConn) error {
	if err := uConn.BuildHandshakeState(); err != nil {
		return err
	}
	kept := uConn.Extensions[:0]
	for _, ext := range uConn.Extensions {
		switch ext.(type) {
		case *utls.GREASEEncryptedClientHelloExtension, *utls.UnimplementedECHExtension:
			continue
		}
		kept = append(kept, ext)
	}
	uConn.Extensions = kept
	return nil
}

func dialUTLSOnce(ctx context.Context, ip, port, sniName, verifyHost string, nextProtos []string, helloID utls.ClientHelloID, wrapConn func(net.Conn) net.Conn) (*utls.UConn, error) {
	tcpTimeout := 3500 * time.Millisecond
	// 端口不能写死 443：原域名模式下客户端可能访问 2053/2083/2087/2096/8443 等
	// MITM 认可的非标 HTTPS 端口（proxy.go 已把它们保留进上游地址），
	// 拨到 443 会打到另一个服务或直接握手失败。
	if port == "" {
		port = "443"
	}
	rawConn, err := (&net.Dialer{
		Timeout:   tcpTimeout,
		KeepAlive: 30 * time.Second,
	}).DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return nil, err
	}
	var baseConn net.Conn = rawConn
	if wrapConn != nil {
		baseConn = wrapConn(rawConn)
	}
	uConn := utls.UClient(baseConn, &utls.Config{
		ServerName:         sniName,
		InsecureSkipVerify: true,
		NextProtos:         nextProtos,
	}, helloID)
	// 非 ECH 的 uTLS 通道（伪装/空 SNI、分片降级）必须剔除预设指纹里的 0xfe0d GREASE-ECH 扩展，
	// 否则会被针对该扩展的规则直接 RST。
	if err := stripECHGrease(uConn); err != nil {
		rawConn.Close()
		return nil, err
	}
	hsCtx, hsCancel := context.WithTimeout(ctx, 5*time.Second)
	defer hsCancel()
	if err := uConn.HandshakeContext(hsCtx); err != nil {
		rawConn.Close()
		return nil, err
	}
	if cerr := validateUpstreamCert(ctx, verifyHost, uConn.ConnectionState().PeerCertificates); cerr != nil {
		rawConn.Close()
		return nil, cerr
	}
	return uConn, nil
}

func isTLSRetryableError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded") {
		return false
	}
	return strings.Contains(msg, "tls:") ||
		strings.Contains(msg, "handshake failure") ||
		strings.Contains(msg, "unexpected eof") ||
		strings.Contains(msg, "reset") ||
		strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "closed by the remote host") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection refused")
}

// dialUTLSWithWrapper 统一的 uTLS 拨号与上游证书校验封装（供 SNI 伪装与 Fragment 分片模式共同复用）：
//   - 在 Fragment 模式下，若双记录 TLS 分片握手被源站（如 DDoS-Guard / nyaa.si）以 tls: handshake failure 拒绝，
//     自动无感降级至「纯 TCP 层分段 + Chrome_120」以及「纯 TCP 层分段 + Firefox_120（不含实验性 Kyber 扩展）」，
//     确保既能绕过 GFW SNI 检测，又能 100% 兼容各类严苛源站 TLS 栈。
//   - 若首次拨号就是 TCP 连接/握手超时，立即跳过该 IP，杜绝同一个死 IP 串行重试 3 次（10s x 3 = 30s）。
func dialUTLSWithWrapper(ctx context.Context, ip, port, sniName, verifyHost string, nextProtos []string, wrapConn func(net.Conn) net.Conn) (*utls.UConn, error) {
	uConn, err := dialUTLSOnce(ctx, ip, port, sniName, verifyHost, nextProtos, utls.HelloChrome_120, wrapConn)
	if err == nil || ctx.Err() != nil {
		return uConn, err
	}
	needRetry := isTLSRetryableError(err)
	if IsCertError(err) && strings.Contains(strings.ToLower(err.Error()), "ddos-guard") {
		needRetry = true
	} else if IsCertError(err) {
		return uConn, err
	}
	if wrapConn != nil && needRetry {
		tcpWrap := func(c net.Conn) net.Conn {
			return newTCPFragmentConn(c, 32)
		}
		if uConn2, err2 := dialUTLSOnce(ctx, ip, port, sniName, verifyHost, nextProtos, utls.HelloChrome_120, tcpWrap); err2 == nil || IsCertError(err2) {
			return uConn2, err2
		} else if isTLSRetryableError(err2) {
			if uConn3, err3 := dialUTLSOnce(ctx, ip, port, sniName, verifyHost, nextProtos, utls.HelloFirefox_120, tcpWrap); err3 == nil || IsCertError(err3) {
				return uConn3, err3
			}
		}
	}
	return nil, err
}

// dialUTLSWithGolangWrapper 为 SNI 通道优先使用 HelloGolang 指纹发起握手：
// Go 标准 TLS ClientHello 不携带 GREASE-ECH(0xfe0d) 扩展，实测在当前网络下
// 伪装 SNI / 空 SNI 都能直接握手成功；若因源站 TLS 栈差异失败，再回退到
// 现有的 Chrome_120（已剥离 0xfe0d）/ Firefox_120 回退链。
func dialUTLSWithGolangWrapper(ctx context.Context, ip, port, sniName, verifyHost string, nextProtos []string, wrapConn func(net.Conn) net.Conn) (*utls.UConn, error) {
	uConn, err := dialUTLSOnce(ctx, ip, port, sniName, verifyHost, nextProtos, utls.HelloGolang, wrapConn)
	if err == nil || ctx.Err() != nil || IsCertError(err) || !isTLSRetryableError(err) {
		return uConn, err
	}
	return dialUTLSWithWrapper(ctx, ip, port, sniName, verifyHost, nextProtos, wrapConn)
}

func getUTLSH2Transport(cacheKey string, dialFn func(ctx context.Context, nextProtos []string) (*utls.UConn, error)) *http2.Transport {
	utlsTransMu.Lock()
	defer utlsTransMu.Unlock()
	now := time.Now()
	if e, ok := utlsH2Trans[cacheKey]; ok {
		e.lastUsed = now
		return e.tr
	}
	t := &http2.Transport{
		AllowHTTP:       false,
		IdleConnTimeout: 90 * time.Second,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			uConn, err := dialFn(ctx, []string{"h2", "http/1.1"})
			if err != nil {
				return nil, err
			}
			if uConn.ConnectionState().NegotiatedProtocol != "h2" {
				uConn.Close()
				return nil, fmt.Errorf("upstream negotiated %q, not h2", uConn.ConnectionState().NegotiatedProtocol)
			}
			return uConn, nil
		},
	}
	if len(utlsH2Trans) >= maxSNICacheEntries {
		// LRU：淘汰最久未使用的连接池，而不是随机淘汰（issue #45）。
		var oldestKey string
		var oldest time.Time
		for k, e := range utlsH2Trans {
			if oldestKey == "" || e.lastUsed.Before(oldest) {
				oldestKey, oldest = k, e.lastUsed
			}
		}
		if oldestKey != "" {
			if old := utlsH2Trans[oldestKey]; old != nil {
				old.tr.CloseIdleConnections()
			}
			delete(utlsH2Trans, oldestKey)
		}
	}
	utlsH2Trans[cacheKey] = &utlsH2Entry{tr: t, lastUsed: now}
	return t
}

func getUTLSH1Client(cacheKey string, dialFn func(ctx context.Context, nextProtos []string) (*utls.UConn, error)) *http.Client {
	utlsTransMu.Lock()
	defer utlsTransMu.Unlock()
	now := time.Now()
	if e, ok := utlsH1Clients[cacheKey]; ok {
		e.lastUsed = now
		return e.client
	}
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialFn(ctx, []string{"http/1.1"})
		},
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		MaxConnsPerHost:     64,
		IdleConnTimeout:     90 * time.Second,
	}
	c := &http.Client{
		Transport:     tr,
		Timeout:       netdial.OpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if len(utlsH1Clients) >= maxSNICacheEntries {
		// LRU：淘汰最久未使用，而不是随机淘汰（issue #45）。
		var oldestKey string
		var oldest time.Time
		for k, e := range utlsH1Clients {
			if oldestKey == "" || e.lastUsed.Before(oldest) {
				oldestKey, oldest = k, e.lastUsed
			}
		}
		if oldestKey != "" {
			if old := utlsH1Clients[oldestKey]; old != nil {
				if oldTr, ok := old.client.Transport.(*http.Transport); ok {
					oldTr.CloseIdleConnections()
				}
			}
			delete(utlsH1Clients, oldestKey)
		}
	}
	utlsH1Clients[cacheKey] = &utlsH1Entry{client: c, lastUsed: now}
	return c
}

// roundTripUTLS 复用 DoH 解析、H2/H1.1 自适应降级、证书错误透传与连接池淘汰逻辑（供 SNIFrontDo 与 FragmentDo 共用）。
func roundTripUTLS(req *http.Request, ipMode, tag, sniName string, wrapConn func(net.Conn) net.Conn) (*http.Response, error) {
	normMode := resolveEffectiveIPMode(ipMode)
	host := extractRequestHost(req)
	port := requestTargetPort(req)
	// 「强行访问」（allowBadCert）必须独占一类连接池键：TLS 校验只发生在**首次拨号**，
	// 连接进池后后续请求直接复用、不会重新校验。共池会让用户对某个 MITM 站点的一次
	// 「强行访问」变成之后所有普通请求的静默跳过校验。
	force := allowBadCert(req.Context())
	ips, err := ResolveHostIPsByMode(req.Context(), host, normMode)
	if err != nil {
		return nil, err
	}
	effectiveSNI := sniName
	if strings.EqualFold(effectiveSNI, "none") {
		effectiveSNI = ""
	} else if effectiveSNI == "" {
		if tag == "frag" {
			effectiveSNI = host
		} else if tag == "sni" {
			effectiveSNI = ConsistentDefaultSNIForHost(host)
		}
	}

	ips = netdial.OrderIPsHealthyFirst(ips)
	// 单通道最多串行尝试前 3 个健康候选 IP，避免 CDN 域名返回 8~10 个 A 记录时
	// 在 fragment 阶段耗尽几十秒导致浏览器超时或迟迟无法进入 sni/ech 竞速。
	const maxUTLSIPAttempts = 3
	if len(ips) > maxUTLSIPAttempts {
		ips = ips[:maxUTLSIPAttempts]
	}
	shard := utlsH2ShardRR.Add(1) % 2
	var lastErr error
	for i, ip := range ips {
		if req.Context() != nil && req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		if i > 0 {
			rewindRequestBody(req)
		}
		// cacheKey 必须含端口与 force：端口不同的上游是不同服务；force 见上方注释。
		cacheKey := fmt.Sprintf("%s|%s|%s|%s|%s|%d", tag, ip, effectiveSNI, host, port, shard)
		if force {
			cacheKey += "|force"
		}
		dialFn := func(ctx context.Context, nextProtos []string) (*utls.UConn, error) {
			if force {
				// 显式注入：http2/http1 transport 传来的 ctx 不保证携带请求 ctx 上的 value。
				ctx = WithAllowBadCert(ctx)
			}
			// SNI 通道优先使用 HelloGolang 指纹：标准 Go ClientHello 不含 0xfe0d（ECH/GREASE-ECH），
			// 实测在会 RST 含 0xfe0d 连接的网络上仍可正常完成 TLS 握手（SNI Golang）。
			if tag == "sni" || tag == "sni-none" {
				return dialUTLSWithGolangWrapper(ctx, ip, port, effectiveSNI, host, nextProtos, wrapConn)
			}
			return dialUTLSWithWrapper(ctx, ip, port, effectiveSNI, host, nextProtos, wrapConn)
		}
		resp, err := getUTLSH2Transport(cacheKey, dialFn).RoundTrip(req)
		if err == nil {
			netdial.ClearBadIP(ip)
			return resp, nil
		}
		if IsCertError(err) {
			return nil, err
		}
		if errors.Is(err, context.Canceled) || (req.Context() != nil && errors.Is(req.Context().Err(), context.Canceled)) {
			// 客户端主动取消（如浏览器切页或滑动离开可视区缩略图），绝不是底层连接/IP 失败！
			// 绝对不可因此清理 utlsH2Trans 连接池，更绝对不可清空 ipCache，避免导致其他并发下载 Pixiv 图片的连接被连带腰斩！
			return nil, err
		}
		if strings.Contains(err.Error(), "not h2") {
			rewindRequestBody(req)
			if resp1, err1 := getUTLSH1Client(cacheKey, dialFn).Do(req); err1 == nil {
				netdial.ClearBadIP(ip)
				return resp1, nil
			} else {
				if IsCertError(err1) {
					return nil, err1
				}
				if errors.Is(err1, context.Canceled) || (req.Context() != nil && errors.Is(req.Context().Err(), context.Canceled)) {
					return nil, err1
				}
				err = err1
			}
		}
		// 仅在网络层不可达/超时（TCP 建连失败）时标记坏 IP 并清 DNS 缓存；
		// TLS 握手拒绝（如伪装 SNI 被源站返回 tls: unrecognized_name / handshake failure）属于通道不兼容，
		// 绝不应拉黑该 IP 或清空 ipCache 连坐其他通道（fragment / sni / ech）。
		if isIPUnreachableError(err) {
			netdial.MarkBadIP(ip)
		}
		lastErr = err
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			utlsTransMu.Lock()
			if old, ok := utlsH2Trans[cacheKey]; ok {
				old.tr.CloseIdleConnections()
				delete(utlsH2Trans, cacheKey)
			}
			if oldClient, ok := utlsH1Clients[cacheKey]; ok {
				if oldTr, okTr := oldClient.client.Transport.(*http.Transport); okTr {
					oldTr.CloseIdleConnections()
				}
				delete(utlsH1Clients, cacheKey)
			}
			utlsTransMu.Unlock()
		}
	}
	if lastErr != nil && !errors.Is(lastErr, context.Canceled) && isIPUnreachableError(lastErr) {
		ipCacheMu.Lock()
		delete(ipCache, host+"|"+normMode)
		ipCacheMu.Unlock()
	}
	return nil, fmt.Errorf("all IPs failed for %s: %w", host, lastErr)
}

// isIPUnreachableError 判断错误是否属于 IP/传输层不可达（TCP 建连超时、拒绝、路由不可达），
// 与 TLS 协议层拒绝（unrecognized_name、handshake failure、alert）严格区分，防止跨通道误拉黑健康 IP。
func isIPUnreachableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "tls:") || strings.Contains(msg, "handshake failure") || strings.Contains(msg, "unrecognized name") {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	for _, pat := range []string{"dial tcp", "i/o timeout", "connection refused", "network is unreachable", "host is unreachable", "no route to host"} {
		if strings.Contains(msg, pat) {
			return true
		}
	}
	return false
}

// requestTargetPort 取本次请求要连的上游端口，缺省 443。
//
// 门户模式下上游 URL 不带端口；原域名模式下 proxy.go 会把客户端真实端口拼进 Host
// （2053/2083/2087/2096/8443 等 MITM 认可的端口），这里必须把它带下去，
// 否则 SNI / Fragment 通道会一律拨 443。
func requestTargetPort(req *http.Request) string {
	if req == nil {
		return "443"
	}
	if p := netdial.ExtractPort(req.Host); p != "" {
		return p
	}
	if req.URL != nil {
		if p := netdial.ExtractPort(req.URL.Host); p != "" {
			return p
		}
	}
	return "443"
}

// DialRawTLS 为需要原始字节流的场景（WebSocket over CONNECT MITM 等）建立到 host:443 的
// 已握手 uTLS 连接：DoH 解析 + 与主传输一致的 uTLS 指纹与 ClientHello 分片重试 + 上游证书核对。
//
// 分片包装只在首包（ClientHello）生效，握手完成后的业务字节流（WebSocket 帧等）原样透传，
// 不会拖慢长连接吞吐。
func DialRawTLS(ctx context.Context, host, ipMode string) (net.Conn, error) {
	host = netdial.CleanHost(host)
	if host == "" {
		return nil, fmt.Errorf("DialRawTLS: empty host")
	}
	norm := resolveEffectiveIPMode(ipMode)
	ips, err := ResolveHostIPsByMode(ctx, host, norm)
	if err != nil {
		return nil, err
	}
	fragWrap := func(c net.Conn) net.Conn { return newTCPFragmentConn(c, 32) }
	var lastErr error
	for _, ip := range ips {
		uConn, derr := dialUTLSWithWrapper(ctx, ip, "443", host, host, []string{"http/1.1"}, fragWrap)
		if derr == nil {
			return uConn, nil
		}
		if IsCertError(derr) {
			return nil, derr
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DialRawTLS: no usable IP for %s", host)
	}
	return nil, lastErr
}

func SNINoneDo(req *http.Request, ipMode ...string) (*http.Response, error) {
	mode := ""
	if len(ipMode) > 0 {
		mode = ipMode[0]
	}
	return roundTripUTLS(req, mode, "sni-none", "none", nil)
}

func SNIFrontDo(req *http.Request, ipMode ...string) (*http.Response, error) {
	mode := ""
	if len(ipMode) > 0 {
		mode = ipMode[0]
	}
	var customSNI string
	if req != nil && req.Context() != nil {
		if v, ok := req.Context().Value(sniServerNameKey{}).(string); ok && v != "" {
			customSNI = v
		}
	}
	return roundTripUTLS(req, mode, "sni", customSNI, nil)
}
