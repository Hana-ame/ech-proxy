package echproxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"github.com/Hana-ame/ech-proxy/echproxy/rewrite"
)

// RouteAction 表示统一路由决策链的最终动作。
// 优先级从高到低：Direct > Fallback > NoMITMFragment > MITMProxy。
type RouteAction string

const (
	RouteDirect         RouteAction = "direct"
	RouteFallback       RouteAction = "fallback"
	RouteNoMITMFragment RouteAction = "no-mitm-fragment"
	RouteMITMProxy      RouteAction = "mitm-proxy"
)

// RouteDecision 是单次域名路由判定的完整结果，供 CONNECT / SOCKS5 / ProxyHandler / Web 诊断共用。
type RouteDecision struct {
	Host       string      `json:"host"`
	Action     RouteAction `json:"action"`
	Reason     string      `json:"reason"`
	RuleSource string      `json:"rule_source"`
	AutoHealed bool        `json:"auto_healed"`
	CachedMode string      `json:"cached_mode,omitempty"`
}

// AutoNoMITMEntry 记录因客户端拒绝本地 CA（如证书固定 Cert Pinning）而被自动降级为免 MITM 分片隧道的域名。
type AutoNoMITMEntry struct {
	Host      string    `json:"host"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

const (
	autoNoMITMTTL        = 30 * time.Minute
	maxAutoNoMITMEntries = 512
)

var (
	routingRulesMu   sync.RWMutex
	autoNoMITMMap    = map[string]AutoNoMITMEntry{}
	manualNoMITMList []string
	manualDirectList []string
	manualBypassList []string
)

// IsClientCertRejectionError 判断 MITM 服务端 TLS 握手报错是否属于客户端拒绝本地自签 CA
// （典型场景：Cert Pinning 桌面 App、未导入根证书的 Firefox / CLI 工具）。
func IsClientCertRejectionError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unknown certificate") ||
		strings.Contains(msg, "bad certificate") ||
		strings.Contains(msg, "unknown ca") ||
		strings.Contains(msg, "certificate unknown") ||
		strings.Contains(msg, "unrecognized name")
}

// RecordAutoNoMITM 将拒绝本地 CA 的域名记入自愈缓存，后续连接自动走「免 MITM 透传分片隧道」。
func RecordAutoNoMITM(host, reason string) {
	h := normalizeRouteHost(host)
	if h == "" {
		return
	}
	now := time.Now()
	routingRulesMu.Lock()
	if len(autoNoMITMMap) >= maxAutoNoMITMEntries {
		for k, v := range autoNoMITMMap {
			if now.After(v.ExpiresAt) {
				delete(autoNoMITMMap, k)
			}
		}
		if len(autoNoMITMMap) >= maxAutoNoMITMEntries {
			for k := range autoNoMITMMap {
				delete(autoNoMITMMap, k)
				break
			}
		}
	}
	autoNoMITMMap[h] = AutoNoMITMEntry{
		Host:      h,
		Reason:    strings.TrimSpace(reason),
		CreatedAt: now,
		ExpiresAt: now.Add(autoNoMITMTTL),
	}
	routingRulesMu.Unlock()
}

// IsAutoNoMITM 判断域名是否正处于 Cert Pinning 免 MITM 自愈期。
func IsAutoNoMITM(host string) bool {
	h := normalizeRouteHost(host)
	if h == "" {
		return false
	}
	routingRulesMu.RLock()
	e, ok := autoNoMITMMap[h]
	routingRulesMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(e.ExpiresAt) {
		routingRulesMu.Lock()
		delete(autoNoMITMMap, h)
		routingRulesMu.Unlock()
		return false
	}
	return true
}

// ClearAutoNoMITM 清除单个域名的免 MITM 自愈记录。
func ClearAutoNoMITM(host string) {
	h := normalizeRouteHost(host)
	if h == "" {
		return
	}
	routingRulesMu.Lock()
	delete(autoNoMITMMap, h)
	routingRulesMu.Unlock()
}

// ClearAllAutoNoMITM 清空全部免 MITM 自愈记录。
func ClearAllAutoNoMITM() {
	routingRulesMu.Lock()
	autoNoMITMMap = map[string]AutoNoMITMEntry{}
	routingRulesMu.Unlock()
}

// ListAutoNoMITM 返回当前有效的免 MITM 自愈域名列表（按域名排序）。
func ListAutoNoMITM() []AutoNoMITMEntry {
	now := time.Now()
	routingRulesMu.RLock()
	out := make([]AutoNoMITMEntry, 0, len(autoNoMITMMap))
	for _, e := range autoNoMITMMap {
		if now.Before(e.ExpiresAt) {
			out = append(out, e)
		}
	}
	routingRulesMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// SetManualNoMITMDomains 设置用户自定义的免 MITM 域名列表。
func SetManualNoMITMDomains(domains []string) {
	clean := normalizeDomainList(domains)
	routingRulesMu.Lock()
	manualNoMITMList = clean
	routingRulesMu.Unlock()
}

// GetManualNoMITMDomains 获取用户自定义的免 MITM 域名列表副本。
func GetManualNoMITMDomains() []string {
	routingRulesMu.RLock()
	defer routingRulesMu.RUnlock()
	return append([]string(nil), manualNoMITMList...)
}

// SetManualDirectDomains 设置用户自定义的直连域名列表。
func SetManualDirectDomains(domains []string) {
	clean := normalizeDomainList(domains)
	routingRulesMu.Lock()
	manualDirectList = clean
	routingRulesMu.Unlock()
}

// GetManualDirectDomains 获取用户自定义的直连域名列表副本。
func GetManualDirectDomains() []string {
	routingRulesMu.RLock()
	defer routingRulesMu.RUnlock()
	return append([]string(nil), manualDirectList...)
}

// SetManualBypassDomains 设置用户自定义的上游 Fallback 绕过域名列表。
func SetManualBypassDomains(domains []string) {
	clean := normalizeDomainList(domains)
	routingRulesMu.Lock()
	manualBypassList = clean
	routingRulesMu.Unlock()
}

// GetManualBypassDomains 获取用户自定义的上游 Fallback 绕过域名列表副本。
func GetManualBypassDomains() []string {
	routingRulesMu.RLock()
	defer routingRulesMu.RUnlock()
	return append([]string(nil), manualBypassList...)
}

func normalizeRouteHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(netdial.CleanHost(host)))
	return strings.TrimSuffix(h, ".")
}

func normalizeDomainList(domains []string) []string {
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" || strings.HasPrefix(d, "#") || strings.HasPrefix(d, "//") {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

func matchDomainSuffixList(host string, list []string) bool {
	if host == "" || len(list) == 0 {
		return false
	}
	for _, rule := range list {
		if host == rule || strings.HasSuffix(host, "."+rule) {
			return true
		}
	}
	return false
}

// DecideRoute 执行统一路由决策链：
//  1. Direct（直连，不经 MITM）：本机/保留地址、用户直连规则、内置 directBypass
//  2. Fallback（直交上游代理）：用户 bypass 规则或 bypass.txt（且已配置 -fallback）
//  3. NoMITMFragment（免解密 TLS 分片透传）：强制免 MITM（如 Android 无证书模式 / nomitm）、手动 no-mitm 规则、或 Cert Pinning 自动自愈命中
//  4. MITMProxy（全功能多通道竞速）或 Direct（白名单模式下未命中）
func DecideRoute(host string, adScript *rewrite.AdScriptManager, allMode bool, forceNoMITM bool) RouteDecision {
	h := normalizeRouteHost(host)
	dec := RouteDecision{Host: h}
	if cached, ok := cloudflare_ech.GetCachedRoute(h); ok {
		dec.CachedMode = cached
	}

	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		dec.Action = RouteDirect
		dec.Reason = "loopback/private IP"
		dec.RuleSource = "builtin-local"
		return dec
	}

	routingRulesMu.RLock()
	directCustom := manualDirectList
	bypassCustom := manualBypassList
	noMITMCustom := manualNoMITMList
	routingRulesMu.RUnlock()

	if matchDomainSuffixList(h, directCustom) {
		dec.Action = RouteDirect
		dec.Reason = "matched custom direct domain rule"
		dec.RuleSource = "user-direct"
		return dec
	}
	if adScript != nil && adScript.IsDirectBypassed(h) {
		dec.Action = RouteDirect
		dec.Reason = "matched builtin direct-bypass (banking/OS/OCSP)"
		dec.RuleSource = "direct-bypass"
		return dec
	}

	hasFallback := strings.TrimSpace(GetFallbackProxy()) != ""
	if hasFallback {
		if matchDomainSuffixList(h, bypassCustom) {
			dec.Action = RouteFallback
			dec.Reason = "matched custom bypass domain rule"
			dec.RuleSource = "user-bypass"
			return dec
		}
		if adScript != nil && adScript.IsBypassed(h) {
			dec.Action = RouteFallback
			dec.Reason = "matched bypass.txt / foreign-sensitive rule"
			dec.RuleSource = "bypass.txt"
			return dec
		}
	}

	if forceNoMITM {
		dec.Action = RouteNoMITMFragment
		dec.Reason = "no-MITM transparent fragment mode enabled"
		dec.RuleSource = "mode-nomitm"
		return dec
	}
	if matchDomainSuffixList(h, noMITMCustom) {
		dec.Action = RouteNoMITMFragment
		dec.Reason = "matched custom no-mitm domain rule"
		dec.RuleSource = "user-nomitm"
		return dec
	}
	if IsAutoNoMITM(h) {
		dec.Action = RouteNoMITMFragment
		dec.Reason = "auto-healed after client rejected local CA (Cert Pinning)"
		dec.RuleSource = "auto-heal"
		dec.AutoHealed = true
		return dec
	}

	effectiveAll := allMode
	if adScript != nil {
		effectiveAll = adScript.AllMode()
	}
	if effectiveAll {
		dec.Action = RouteMITMProxy
		dec.Reason = "global proxy mode (-all)"
		dec.RuleSource = "all-mode"
		return dec
	}
	if adScript != nil {
		for _, wl := range adScript.Whitelist() {
			w := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(wl), "*."))
			if w != "" && (h == w || strings.HasSuffix(h, "."+w)) {
				dec.Action = RouteMITMProxy
				dec.Reason = "matched PAC whitelist (pac.txt)"
				dec.RuleSource = "pac.txt"
				return dec
			}
		}
	}

	dec.Action = RouteDirect
	dec.Reason = "not matched by PAC whitelist"
	dec.RuleSource = "default-direct"
	return dec
}

// DialViaFallbackProxy 通过已配置的 -fallback 上游代理建立到 targetHost:targetPort 的原始 TCP 隧道。
// 同时支持 HTTP CONNECT 代理（http://）与 SOCKS5 代理（socks5:// / socks5h://）。
func DialViaFallbackProxy(ctx context.Context, targetHost, targetPort string) (net.Conn, error) {
	raw := GetFallbackProxy()
	u := parseFallbackProxyURL(raw)
	if u == nil {
		return nil, errors.New("fallback proxy is not configured")
	}
	scheme := strings.ToLower(u.Scheme)
	proxyAddr := u.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		switch scheme {
		case "socks5", "socks5h":
			proxyAddr = net.JoinHostPort(proxyAddr, "1080")
		case "https":
			proxyAddr = net.JoinHostPort(proxyAddr, "443")
		default:
			proxyAddr = net.JoinHostPort(proxyAddr, "80")
		}
	}

	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial fallback proxy %s: %w", proxyAddr, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	switch scheme {
	case "socks5", "socks5h":
		if err := handshakeUpstreamSOCKS5(conn, u, targetHost, targetPort); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	default:
		if err := handshakeUpstreamHTTPConnect(conn, u, targetHost, targetPort); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
}

func handshakeUpstreamHTTPConnect(conn net.Conn, proxyURL *url.URL, host, port string) error {
	target := net.JoinHostPort(host, port)
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(target)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(target)
	sb.WriteString("\r\n")
	if proxyURL.User != nil {
		user := proxyURL.User.Username()
		pass, _ := proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(cred)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return fmt.Errorf("write fallback CONNECT: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("read fallback CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fallback CONNECT rejected with status %d", resp.StatusCode)
	}
	return nil
}

func handshakeUpstreamSOCKS5(conn net.Conn, proxyURL *url.URL, host, port string) error {
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return fmt.Errorf("invalid target port %q", port)
	}
	hasAuth := proxyURL.User != nil && proxyURL.User.Username() != ""
	var greet []byte
	if hasAuth {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greet); err != nil {
		return fmt.Errorf("socks5 greet write: %w", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("socks5 greet read: %w", err)
	}
	if methodResp[0] != 0x05 {
		return fmt.Errorf("unexpected socks version %d", methodResp[0])
	}
	switch methodResp[1] {
	case 0x00:
		// no auth
	case 0x02:
		if !hasAuth {
			return errors.New("socks5 upstream requires auth")
		}
		u := proxyURL.User.Username()
		p, _ := proxyURL.User.Password()
		if len(u) > 255 || len(p) > 255 {
			return errors.New("socks5 credentials too long")
		}
		authReq := make([]byte, 0, 3+len(u)+len(p))
		authReq = append(authReq, 0x01, byte(len(u)))
		authReq = append(authReq, u...)
		authReq = append(authReq, byte(len(p)))
		authReq = append(authReq, p...)
		if _, err := conn.Write(authReq); err != nil {
			return fmt.Errorf("socks5 auth write: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("socks5 auth read: %w", err)
		}
		if authResp[1] != 0x00 {
			return errors.New("socks5 upstream auth failed")
		}
	default:
		return fmt.Errorf("socks5 upstream rejected auth methods (0x%02x)", methodResp[1])
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("socks5 target host too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(portNum>>8), byte(portNum))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fmt.Errorf("socks5 connect read: %w", err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fmt.Errorf("socks5 upstream connect failed (rep=0x%02x)", head[1])
	}
	var skipLen int
	switch head[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return err
		}
		skipLen = int(dlen[0]) + 2
	default:
		return fmt.Errorf("socks5 invalid reply atyp 0x%02x", head[3])
	}
	if skipLen > 0 {
		discard := make([]byte, skipLen)
		if _, err := io.ReadFull(conn, discard); err != nil {
			return err
		}
	}
	return nil
}
