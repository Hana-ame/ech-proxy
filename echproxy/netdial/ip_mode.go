package netdial

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	DialTimeout   = 10 * time.Second
	DoHTimeout    = 10 * time.Second
	OpTimeout     = 5 * time.Minute
	RetryAttempts = 3
	RetryBackoff  = 1500 * time.Millisecond
	DefaultIPMode = "v4"

	// DefaultSiteHost 是项目自有服务域名（DoH / ads.js / pac.txt / block.json 共用）的
	// **唯一 true source**。其它包必须引用它派生，不得再各自硬编码该域名。
	DefaultSiteHost = "4545810.xyz"

	bootstrapCacheTTL      = 5 * time.Minute
	bootstrapNegCacheTTL   = 15 * time.Second
	maxBootstrapCacheItems = 512

	badIPCooldown            = 3 * time.Minute
	maxBadIPEntries          = 1024
	happyEyeballsMaxParallel = 3
	happyEyeballsStagger     = 100 * time.Millisecond
)

type insideDoHKey struct{}

// WithInsideDoH 在 Context 中标记当前调用链正处于 DoH 请求内部。
// 当拨号处于 DoH 查询内部时，ResolveIPs 严禁再次回调 DoHResolver，彻底阻断 DoH 域名自解析的无限递归与协程爆炸。
func WithInsideDoH(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, insideDoHKey{}, true)
}

// IsInsideDoH 报告当前 Context 是否正处于 DoH 查询内部。
func IsInsideDoH(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(insideDoHKey{}).(bool)
	return v
}

var cloudflareCIDRs = []string{
	"104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "141.101.64.0/18",
	"173.245.48.0/20", "188.114.96.0/20", "190.93.240.0/20", "197.234.240.0/22",
	"198.41.128.0/17", "162.158.0.0/15", "103.21.244.0/22", "103.22.200.0/22",
	"103.31.4.0/22", "108.162.192.0/18", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

var cloudflareNets = parseCIDRList(cloudflareCIDRs)

var reservedCIDRs = []string{
	"0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

var reservedNets = parseCIDRList(reservedCIDRs)

func parseCIDRList(cidrs []string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}

// CleanHost 归一化主机名（转小写、去空白、剥离端口号与末尾点号），供全项目复用。
func CleanHost(hostport string) string {
	h := strings.ToLower(strings.TrimSpace(hostport))
	if name, _, err := net.SplitHostPort(h); err == nil {
		h = name
	}
	return strings.TrimSuffix(h, ".")
}

// ExtractPort 提取 host:port 中的端口号（无端口时返回空字符串）。
func ExtractPort(hostport string) string {
	if _, p, err := net.SplitHostPort(strings.TrimSpace(hostport)); err == nil {
		return p
	}
	return ""
}

// IsPort443 判断地址是否指向 443 端口。
func IsPort443(addr string) bool {
	addr = strings.TrimSpace(addr)
	if p := ExtractPort(addr); p != "" {
		return p == "443"
	}
	return strings.HasSuffix(addr, ":443")
}

// NormalizeLoopbackHostPort 将监听地址（如 ":8443" 或 "0.0.0.0:8443"）转换为客户端可访问的 "127.0.0.1:<port>"。
func NormalizeLoopbackHostPort(listenAddr, defaultAddr string) string {
	if defaultAddr == "" {
		defaultAddr = "127.0.0.1:8443"
	}
	listenAddr = strings.TrimSpace(listenAddr)
	if listenAddr == "" {
		return defaultAddr
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return defaultAddr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// NormalizeDomainEntry 将域名条目（支持剥离协议头、路径、端口与 *. 通配前缀）归一化为纯域名。
func NormalizeDomainEntry(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	for strings.HasPrefix(s, "*.") {
		s = strings.TrimPrefix(s, "*.")
	}
	s = strings.Trim(s, ".")
	if s == "" || strings.ContainsAny(s, " \t\r\n/\\:*?<>\"'") || !strings.Contains(s, ".") {
		return ""
	}
	return s
}

func IsCloudflareIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range cloudflareNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func IsPrivateOrReservedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range reservedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func NormalizeIPMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "4", "v4", "ipv4":
		return "v4"
	case "6", "v6", "ipv6":
		return "v6"
	case "dual", "auto":
		return "dual"
	default:
		return ""
	}
}

func EffectiveIPMode(mode string) string {
	if norm := NormalizeIPMode(mode); norm != "" {
		return norm
	}
	return DefaultIPMode
}

func ValidateIPMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "4", "v4", "ipv4":
		return "v4", nil
	case "dual", "auto":
		return "dual", nil
	case "6", "v6", "ipv6":
		return "v6", nil
	default:
		return "", fmt.Errorf("invalid ipmode %q (valid: ipv4/4 [default], dual, ipv6/6)", raw)
	}
}

func FormatIPMode(mode string) string {
	switch EffectiveIPMode(mode) {
	case "v4":
		return "ipv4 (4 = ipv4 only)"
	case "v6":
		return "ipv6 (6 = ipv6 only)"
	default:
		return "dual"
	}
}

