package cloudflare_ech

import (
	"context"
	"crypto/tls"
	"fmt"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	shellDomain = "cloudflare-ech.com"

	// DefaultDoHHost 是首选 DoH 端点的主机名 —— 引用 netdial.DefaultSiteHost（全项目唯一 true source）。
	DefaultDoHHost = netdial.DefaultSiteHost
	// DefaultPrimaryDoHURL 是首选 DoH 端点，由 DefaultDoHHost 派生。
	DefaultPrimaryDoHURL = "https://" + DefaultDoHHost + "/doh"
	// DefaultSecondaryDoHURL 是次选兜底 DoH 端点（Cloudflare 1.1.1.1 官方 DoH JSON/Wire 路径：https://1.1.1.1/dns-query）。
	DefaultSecondaryDoHURL = "https://1.1.1.1/dns-query"

	defaultDohURL      = DefaultPrimaryDoHURL
	fallbackDohURL     = DefaultSecondaryDoHURL
	dialTimeout        = netdial.DialTimeout
	dohTimeout         = netdial.DoHTimeout
	minTTL             = 60
	maxTTL             = 24 * 3600
	maxECHCacheSize    = 256
	echNegCacheTTL     = 5 * time.Minute
	maxECHNegCacheSize = 512
)

func init() {
	netdial.DoHResolver = ResolveHostIPsByMode
}

const echH2PoolShards = 4

// Client 是基于 cloudflare-ech.com ECH 域前置的 HTTP 客户端。
// 内部维护多条独立的 http2.Transport 分片连接池（默认 4 路轮询），
// 避免晚高峰高丢包时所有并发请求挤在同一条 TCP 连接上触发 HTTP/2 队头阻塞。
const echShardCooldown = 30 * time.Second

type Client struct {
	pool     []*http.Client
	badUntil []atomic.Int64
	rr       atomic.Uint64

	// ipMode / force 记录创建参数：ECH 配置热更新时 refreshLoop 要按原样重建池，
	// 而池的 map 键把 force 也编进去了（"v4|force"），不能拿键当 ipMode 用。
	ipMode string
	force  bool
}

type echEntry struct {
	config []byte
	expiry time.Time
}

type echFlightCall struct {
	done chan struct{}
	cfg  []byte
	err  error
}

type runtimeConfig struct {
	dohURL      string
	fallbackURL string
	dialIP      string
	ipMode      string
}

var (
	cfgPtr            atomic.Pointer[runtimeConfig]
	cacheMu           sync.Mutex
	cache             = map[string]*echEntry{}
	echNegCache       = map[string]time.Time{}
	echFlightMu       sync.Mutex
	echFlights        = map[string]*echFlightCall{}
	targetECHFlightMu sync.Mutex
	targetECHFlights  = map[string]*echFlightCall{}
	clientsMu         sync.Mutex
	clients           = map[string]*Client{}
	lastECHConfig     []byte
	refreshOnce       sync.Once

	dohTransMu        sync.Mutex
	dohDialTransports = map[string]*http.Transport{}

	echSvcParamRE = regexp.MustCompile(`ech="?([A-Za-z0-9+/=]+)"?`)
	wsvcWireRE    = regexp.MustCompile(`\\#\s+(\d+)\s+([0-9a-fA-F\s]+)`)
	nonHexRE      = regexp.MustCompile(`[^0-9a-fA-F]`)
)

func currentConfig() *runtimeConfig {
	if c := cfgPtr.Load(); c != nil {
		return c
	}
	c := &runtimeConfig{
		dohURL:      defaultDohURL,
		fallbackURL: fallbackDohURL,
		ipMode:      netdial.DefaultIPMode, // 默认 ipv4 ("v4")
	}
	cfgPtr.Store(c)
	return c
}

func clearDoHDialTransports() {
	dohTransMu.Lock()
	defer dohTransMu.Unlock()
	for _, tr := range dohDialTransports {
		tr.CloseIdleConnections()
	}
	dohDialTransports = map[string]*http.Transport{}
}

func getDoHDialTransport(dialIP, serverName string) *http.Transport {
	key := dialIP + "|" + serverName
	dohTransMu.Lock()
	defer dohTransMu.Unlock()
	if tr, ok := dohDialTransports[key]; ok {
		return tr
	}
	tr := netdial.Transport().Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return (&net.Dialer{Timeout: dohTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, network, net.JoinHostPort(dialIP, port))
	}
	if serverName != "" {
		tr.TLSClientConfig = &tls.Config{
			ServerName: serverName,
			RootCAs:    netdial.RootPool(),
		}
	}
	dohDialTransports[key] = tr
	return tr
}

// PrimaryDoHURL 返回当前配置的首选 DoH URL。
func PrimaryDoHURL() string {
	return currentConfig().dohURL
}

// SecondaryDoHURL 返回当前配置的次选 DoH URL。
func SecondaryDoHURL() string {
	return currentConfig().fallbackURL
}

// SetDohURL 设置首选 DoH 服务端完整 URL（次选默认保留 https://1.1.1.1/dns-query）。
func SetDohURL(u string) {
	nc := *currentConfig()
	if u == "" {
		u = defaultDohURL
	}
	nc.dohURL = u
	if nc.fallbackURL == "" {
		nc.fallbackURL = fallbackDohURL
	}
	nc.dialIP = ""
	cfgPtr.Store(&nc)
	clearDoHDialTransports()
}

// SetFallbackDohURL 设置次选（兜底）DoH 服务端完整 URL。
func SetFallbackDohURL(u string) {
	nc := *currentConfig()
	nc.fallbackURL = u
	cfgPtr.Store(&nc)
}

// SetDoHConfig 通过域名与引导 IP 配置首选 DoH（跳过对首选 DoH 域名的本地 DNS 解析，次选仍为 https://1.1.1.1/dns-query）。
func SetDoHConfig(host, bootstrapIP string) {
	nc := *currentConfig()
	if host == "" {
		host = DefaultDoHHost
	}
	nc.dohURL = fmt.Sprintf("https://%s/doh", host)
	if nc.fallbackURL == "" {
		nc.fallbackURL = fallbackDohURL
	}
	nc.dialIP = bootstrapIP
	cfgPtr.Store(&nc)
	clearDoHDialTransports()
}

// SetIPMode 设置全局默认上游出口 IP 协议族（默认 "v4"、"v6" 或 "dual"，大小写不敏感）。
func SetIPMode(mode string) {
	nc := *currentConfig()
	nc.ipMode = netdial.EffectiveIPMode(mode)
	cfgPtr.Store(&nc)

	clientsMu.Lock()
	defer clientsMu.Unlock()
	for _, c := range clients {
		c.closeIdleConnections()
	}
	clients = map[string]*Client{}
	closeECHHTTP3Clients()
}

// GetIPMode 返回当前全局默认出口协议族（默认 "v4"、"v6" 或 "dual"）。
func GetIPMode() string {
	return currentConfig().ipMode
}

// CheckDualStack 检查 4545810.xyz 是否发布 A / AAAA 记录。
func CheckDualStack(ctx context.Context) (hasV4, hasV6 bool) {
	ips, err := ResolveHostIPsByMode(ctx, DefaultDoHHost, "dual")
	if err != nil {
		return false, false
	}
	for _, ipStr := range ips {
		if ip := net.ParseIP(ipStr); ip != nil {
			if ip.To4() != nil {
				hasV4 = true
			} else if ip.To16() != nil {
				hasV6 = true
			}
		}
	}
	return
}

// QueryDoH 向当前配置的 DoH 节点发起 DNS 查询（JSON 格式）：
//   - 首选请求 https://4545810.xyz/doh；
//   - 若首选请求失败或返回非 200 状态码，自动无缝切换次选 https://1.1.1.1/dns-query。
func isSelfDoHHost(name string, cfg *runtimeConfig) bool {
	if cfg == nil || cfg.dialIP != "" || cfg.dohURL == "" {
		return false
	}
	u, err := url.Parse(cfg.dohURL)
	if err != nil || u == nil {
		return false
	}
	dohHost := netdial.CleanHost(u.Hostname())
	if dohHost == "" || net.ParseIP(dohHost) != nil {
		return false
	}
	return strings.EqualFold(dohHost, netdial.CleanHost(name))
}

func QueryDoH(ctx context.Context, name string, qtype int) (*http.Response, error) {
	cfg := currentConfig()
	// 当查询的目标域名恰好是首选 DoH 节点自身域名（如 4545810.xyz）且未配置引导 IP 时，
	// 优先直接查询次选 IP DoH（https://1.1.1.1/dns-query），避免先连接自身域名才能解析自身域名的循环依赖。
	if isSelfDoHHost(name, cfg) && cfg.fallbackURL != "" && cfg.fallbackURL != cfg.dohURL {
		ctxSec, cancelSec := context.WithTimeout(ctx, 2*time.Second)
		secondaryURL := fmt.Sprintf("%s?name=%s&type=%d", cfg.fallbackURL, url.QueryEscape(name), qtype)
		resp2, err2 := doDohRequest(ctxSec, secondaryURL, "", cfg.ipMode)
		if err2 == nil && resp2 != nil && resp2.StatusCode == http.StatusOK {
			// 关键：不能在这里立刻 cancelSec()。doDohRequest 只完成到响应头，
			// body 尚未读取；取消 ctx 会关闭底层连接，使调用方随后的 Read 直接返回
			// context.Canceled，这条「自解析兜底」分支就此静默失效。
			// 把 cancel 推迟到 Body.Close，2 秒上限由 WithTimeout 自身的定时器兜底。
			resp2.Body = &bodyWithCancel{ReadCloser: resp2.Body, cancel: cancelSec}
			return resp2, nil
		}
		cancelSec()
		if resp2 != nil && resp2.Body != nil {
			_ = resp2.Body.Close()
		}
	}

	primaryURL := fmt.Sprintf("%s?name=%s&type=%d", cfg.dohURL, url.QueryEscape(name), qtype)
	resp, err := doDohRequest(ctx, primaryURL, cfg.dialIP, cfg.ipMode)
	if err == nil && resp != nil && resp.StatusCode == http.StatusOK {
		return resp, nil
	}

	// 首选失败：若配置了次选 DoH（默认 https://1.1.1.1/dns-query），自动回退请求次选
	if cfg.fallbackURL != "" && cfg.fallbackURL != cfg.dohURL {
		secondaryURL := fmt.Sprintf("%s?name=%s&type=%d", cfg.fallbackURL, url.QueryEscape(name), qtype)
		resp2, err2 := doDohRequest(ctx, secondaryURL, "", cfg.ipMode)
		if err2 == nil && resp2 != nil && resp2.StatusCode == http.StatusOK {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			return resp2, nil
		}
		if resp2 != nil && resp2.Body != nil {
			_ = resp2.Body.Close()
		}
	}

	// 兜底备用：若前序 DoH 均失败（如国内阻断 1.1.1.1:443），回退请求国内高速无污染 DoH（阿里云 223.5.5.5）
	aliyunURL := fmt.Sprintf("https://223.5.5.5/resolve?name=%s&type=%d", url.QueryEscape(name), qtype)
	resp3, err3 := doDohRequest(ctx, aliyunURL, "", cfg.ipMode)
	if err3 == nil && resp3 != nil && resp3.StatusCode == http.StatusOK {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return resp3, nil
	}
	if resp3 != nil && resp3.Body != nil {
		_ = resp3.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("all DoH endpoints failed (primary: %v, aliyun: %v)", err, err3)
	}
	return resp, err
}

// bodyWithCancel 把「释放 ctx」的时机从「拿到响应头」推迟到「response body 关闭」。
//
// 背景：doDohRequest 用 http.Client.Do 只完成到响应头就返回，body 仍在连接上等待读取。
// 若在返回前调用 context 的 cancel，Transport 会立刻关闭该连接，调用方随后的
// Read/Decode 拿到 context.Canceled，表现为「DoH 查询莫名失败」。
type bodyWithCancel struct {
	ReadCloser io.ReadCloser
	cancel     context.CancelFunc
}

func (b *bodyWithCancel) Read(p []byte) (int, error) { return b.ReadCloser.Read(p) }

func (b *bodyWithCancel) Close() error {
	err := b.ReadCloser.Close()
	if b.cancel != nil {
		b.cancel()
		b.cancel = nil
	}
	return err
}

func doDohRequest(ctx context.Context, urlStr, dialIP, ipMode string) (*http.Response, error) {
	// 注入 WithInsideDoH 标记：当底层 Transport 拨号连接 DoH 域名（如 4545810.xyz）时，
	// netdial.ResolveIPs 会直接通过 Bootstrap DoH (1.1.1.1) 解析 DoH 节点 IP，绝不再次回调 DoHResolver 造成无限递归与内存爆炸。
	dohCtx := netdial.WithInsideDoH(ctx)
	req, err := http.NewRequestWithContext(dohCtx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")

	tr := netdial.Transport()
	if dialIP != "" {
		serverName := ""
		if uParsed, err := url.Parse(urlStr); err == nil && uParsed != nil {
			serverName = uParsed.Host
		}
		tr = getDoHDialTransport(dialIP, serverName)
	} else if ipMode != "" {
		// 若 URL 主机本身是 IPv4 字面量（如次选 1.1.1.1）而当前处于 v6 模式，允许直连该 IP 字面量以防 DoH 死锁
		useMode := ipMode
		if uParsed, err := url.Parse(urlStr); err == nil && uParsed != nil {
			h := uParsed.Hostname()
			if ip := net.ParseIP(h); ip != nil && ip.To4() != nil && ipMode == "v6" {
				useMode = "dual"
			}
		}
		tr = netdial.TransportWithIPMode(useMode)
	}
	return (&http.Client{Transport: tr, Timeout: dohTimeout}).Do(req)
}
