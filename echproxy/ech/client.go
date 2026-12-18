// Package cloudflare_ech 封装三种上游 GFW 绕过与传输隧道模块：
//  1. 方式一（SNI 伪装）：通过 DoH 解析真实 IP + SNI 伪装绕过请求 + 核对服务端回传证书是否与伪装前真实域名（truedomain.com）一致、是否过期（见 sni.go）
//  2. 方式二（ECH 加密）：通过 DoH 解析域名与 HTTPS/ECH 配置 + 使用 Cloudflare ECH 请求 + 核对服务端回传证书（见 client.go）
//  3. 方式三（TLS 分片绕过 GFW）：通过 DoH 解析真实 IP + TLS ClientHello 记录分片（Fragmentation）绕过 GFW DPI + 核对服务端回传证书（见 fragment.go）
//  4. 上游证书校验与强行访问放行控制（见 certcheck.go）
//
// 本模块仅依赖标准库、netdial、logger、utls 与 x/net/http2。
package cloudflare_ech

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/logger"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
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

type dohResponse struct {
	Answer []struct {
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func fetchECHConfig(ctx context.Context, domain string) ([]byte, error) {
	domain = netdial.CleanHost(domain)
	cacheMu.Lock()
	if e, ok := cache[domain]; ok && time.Now().Before(e.expiry) {
		cacheMu.Unlock()
		return e.config, nil
	}
	cacheMu.Unlock()

	echFlightMu.Lock()
	call, inFlight := echFlights[domain]
	if !inFlight {
		call = &echFlightCall{done: make(chan struct{})}
		echFlights[domain] = call
		go func() {
			defer func() {
				echFlightMu.Lock()
				delete(echFlights, domain)
				close(call.done)
				echFlightMu.Unlock()
			}()

			// 拉取预算对齐 OpTimeout（5 分钟）而不是 10 秒：DoH 节点偶发
			// 「连接被远端强制关闭」时抖动窗口可达几十秒~几分钟，10 秒的
			// 硬上限会把 doFetchECHConfig 里的重试预算整体掐死（见其注释）。
			resolveCtx, resolveCancel := context.WithTimeout(context.Background(), netdial.OpTimeout)
			defer resolveCancel()

			call.cfg, call.err = doFetchECHConfig(resolveCtx, domain)
		}()
	}
	echFlightMu.Unlock()

	select {
	case <-call.done:
		return call.cfg, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// doFetchECHConfig 拉取 domain 的 ECH 配置（type=65 SVCB），带指数退避重试。
//
// 为什么不用 netdial.Retry 的固定 3 次 × 1.5s 预算：DoH 节点偶发「连接被
// 远端强制关闭」（Cloudflare 边缘 RST / 本地网络抖动，Windows 上表现为
// wsarecv: An existing connection was forcibly closed by the remote host）时，
// 抖动窗口可持续几十秒~几分钟，固定预算（约 4.5 秒）会让 ECH 初始化整体失败、
// 代理直接启动不起来。这里把预算拉到约 2 分钟（8 次尝试、退避翻倍封顶 30s），
// 配合 QueryDoH 内部「首选 → 1.1.1.1 → 223.5.5.5」三级回退，窗口内基本自愈。
const (
	echFetchAttempts   = 8
	echFetchMaxBackoff = 30 * time.Second
)

func doFetchECHConfig(ctx context.Context, domain string) ([]byte, error) {
	dohURL := currentConfig().dohURL
	cfg, err := retryExponential(ctx, echFetchAttempts, netdial.RetryBackoff, echFetchMaxBackoff, func() ([]byte, error) {
		return fetchECHConfigOnce(ctx, domain)
	})
	if err != nil {
		return nil, fmt.Errorf("DoH %s (after %d attempts): %w", dohURL, echFetchAttempts, err)
	}
	return cfg, nil
}

// retryExponential retries fn up to attempts times, sleeping backoff between
// failures (doubling each round, capped at maxBackoff; cancellable via ctx).
// Returns the first success, or the last error.
func retryExponential(ctx context.Context, attempts int, baseBackoff, maxBackoff time.Duration, fn func() ([]byte, error)) ([]byte, error) {
	var last error
	backoff := baseBackoff
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i > 0 {
			if !sleepCtx(ctx, backoff) {
				return nil, ctx.Err()
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
		v, err := fn()
		if err == nil {
			return v, nil
		}
		last = err
	}
	return nil, last
}

// sleepCtx sleeps for d while respecting ctx cancellation; returns false if cancelled.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// fetchECHConfigOnce 单次拉取：QueryDoH（内部自带首选/1.1.1.1/223.5.5.5 回退）
// → 解析 ech= SvcParam（base64），失败回退 SVCB wire 格式。
func fetchECHConfigOnce(ctx context.Context, domain string) ([]byte, error) {
	dohURL := currentConfig().dohURL
	resp, err := QueryDoH(ctx, domain, 65)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH %s status %d", dohURL, resp.StatusCode)
	}
	var d dohResponse
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, err
	}
	for _, ans := range d.Answer {
		if ans.Type != 65 {
			continue
		}
		var cfg []byte
		if m := echSvcParamRE.FindStringSubmatch(ans.Data); len(m) > 1 {
			cfg, err = base64.StdEncoding.DecodeString(m[1])
		} else if m := wsvcWireRE.FindStringSubmatch(ans.Data); len(m) > 1 {
			var wire []byte
			wire, err = hex.DecodeString(nonHexRE.ReplaceAllString(m[2], ""))
			if err == nil {
				cfg, err = parseSVCBWire(wire)
			}
		}
		if err != nil {
			return nil, err
		}
		if len(cfg) > 0 {
			ttl := ans.TTL
			if ttl < minTTL {
				ttl = minTTL
			} else if ttl > maxTTL {
				ttl = maxTTL
			}
			cacheMu.Lock()
			if len(cache) >= maxECHCacheSize {
				now := time.Now()
				for k, v := range cache {
					if now.After(v.expiry) {
						delete(cache, k)
					}
				}
				if len(cache) >= maxECHCacheSize {
					for k := range cache {
						delete(cache, k)
						break
					}
				}
			}
			cache[domain] = &echEntry{config: cfg, expiry: time.Now().Add(time.Duration(ttl) * time.Second)}
			cacheMu.Unlock()
			return cfg, nil
		}
	}
	return nil, fmt.Errorf("no ECH config found for %s", domain)
}

func parseSVCBWire(wire []byte) ([]byte, error) {
	if len(wire) < 2 {
		return nil, fmt.Errorf("wire too short")
	}
	off := 2
	for off < len(wire) {
		l := int(wire[off])
		off++
		if l == 0 {
			break
		}
		if off+l > len(wire) {
			return nil, fmt.Errorf("truncated target name")
		}
		off += l
	}
	for off+4 <= len(wire) {
		key := int(wire[off])<<8 | int(wire[off+1])
		valLen := int(wire[off+2])<<8 | int(wire[off+3])
		off += 4
		if off+valLen > len(wire) {
			return nil, fmt.Errorf("truncated SvcParam")
		}
		if key == 5 {
			return wire[off : off+valLen], nil
		}
		off += valLen
	}
	return nil, fmt.Errorf("ECH SvcParam not found")
}

// newTransport 构造 ECH-H2 通道的 transport。
//
// force 对应请求上的「强行访问」标记（WithAllowBadCert）。它必须固定在 transport 上、
// 并按 force 分池，理由有两条：
//  1. 证书校验只发生在**首次拨号**（下方 validateUpstreamCert），连接一旦进了池，
//     后续请求直接复用，不会重新校验。若 force 连接与普通连接共池，用户对某个
//     MITM 站点点过一次「强行访问」，之后该站点所有普通请求都会静默复用这条未校验连接。
//  2. http2.Transport 的 DialTLSContext 拿到的是它自己的 ctx，不保证携带请求 ctx 上的
//     value；不显式注入就会让「强行访问」在该通道静默失效（校验永远跑）。
func newTransport(echConfig []byte, ipMode string, force bool) *http2.Transport {
	return &http2.Transport{
		AllowHTTP:       false,
		IdleConnTimeout: 15 * time.Second,
		PingTimeout:     5 * time.Second,
		ReadIdleTimeout: 10 * time.Second,
		DialTLSContext: func(ctx context.Context, _, addr string, _ *tls.Config) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if force {
				ctx = WithAllowBadCert(ctx)
			}
			uCfg := &utls.Config{
				ServerName:                     host,
				EncryptedClientHelloConfigList: echConfig,
				MinVersion:                     tls.VersionTLS13,
				NextProtos:                     []string{"h2", "http/1.1"},
				// 不由 utls 做自动证书校验，改由下方 validateUpstreamCert 统一核对回传证书与真实域名 host（时间 + 域名一致性 + 信任链）
				InsecureSkipVerify: true,
			}
			mode := netdial.NormalizeIPMode(ipMode)
			if mode == "" {
				mode = currentConfig().ipMode
			}
			mode = netdial.EffectiveIPMode(mode)

			// 解析 ECH 接入节点全部候选 IP，交由 Happy Eyeballs 并发竞速与故障轮换（不再死磕 dohIPs[0]）。
			var dialIPs []string
			if dohIPs, derr := ResolveHostIPsByMode(ctx, shellDomain, mode); derr == nil && len(dohIPs) > 0 {
				dialIPs = dohIPs
			}

			var permanentErr error
			conn, err := netdial.Retry(ctx, netdial.RetryAttempts, netdial.RetryBackoff, func() (net.Conn, error) {
				if permanentErr != nil {
					return nil, permanentErr
				}
				echDialTimeout := 3500 * time.Millisecond
				var rawConn net.Conn
				var err error
				if len(dialIPs) > 0 {
					rawConn, err = netdial.DialContextHappyEyeballs(ctx, dialIPs, "443", echDialTimeout)
				} else {
					rawConn, err = netdial.DialContextIPMode(ctx, shellDomain, "443", mode, echDialTimeout)
				}
				if err != nil {
					return nil, err
				}
				remoteIP := ""
				if ra := rawConn.RemoteAddr(); ra != nil {
					remoteIP = netdial.CleanHost(ra.String())
				}
				uConn := utls.UClient(rawConn, uCfg, utls.HelloChrome_120)
				hsCtx, hsCancel := context.WithTimeout(ctx, 4*time.Second)
				hsErr := uConn.HandshakeContext(hsCtx)
				hsCancel()
				if hsErr != nil {
					rawConn.Close()
					// 仅在网络层不可达/超时时拉黑该 IP 并轮换；tls: handshake failure、alert 等
					// TLS 协议层拒绝属于通道/配置不兼容，绝不能拉黑健康 CF IP 连坐其他站点。
					if remoteIP != "" && isIPUnreachableError(hsErr) {
						netdial.MarkBadIP(remoteIP)
					}
					if IsCertError(hsErr) || isDeterministicTLSRejectError(hsErr) {
						permanentErr = hsErr
					}
					return nil, hsErr
				}
				// 核对服务端回传证书是否与伪装前访问的真实域名 host 一致、是否过期
				if cerr := validateUpstreamCert(ctx, host, uConn.ConnectionState().PeerCertificates); cerr != nil {
					rawConn.Close()
					permanentErr = cerr
					return nil, cerr
				}
				if uConn.ConnectionState().NegotiatedProtocol != "h2" {
					rawConn.Close()
					return nil, fmt.Errorf("upstream did not negotiate h2")
				}
				return uConn, nil
			})
			if permanentErr != nil {
				return nil, permanentErr
			}
			return conn, err
		},
	}
}

func newClient(echConfig []byte, ipMode string, force bool) *Client {
	pool := make([]*http.Client, echH2PoolShards)
	for i := 0; i < echH2PoolShards; i++ {
		pool[i] = &http.Client{
			Transport: newTransport(echConfig, ipMode, force),
			Timeout:   0,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &Client{
		pool:     pool,
		badUntil: make([]atomic.Int64, echH2PoolShards),
		ipMode:   ipMode,
		force:    force,
	}
}

func (c *Client) closeIdleConnections() {
	if c == nil {
		return
	}
	for _, cli := range c.pool {
		if cli != nil {
			if tr, ok := cli.Transport.(*http2.Transport); ok {
				tr.CloseIdleConnections()
			}
		}
	}
}

// New 创建并初始化一个新的 ECH 客户端实例。
func New() (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dohTimeout)
	defer cancel()
	echConfig, err := fetchECHConfig(ctx, shellDomain)
	if err != nil {
		return nil, err
	}
	return newClient(echConfig, netdial.DefaultIPMode, false), nil
}

func isIdempotentNoBody(req *http.Request) bool {
	if req == nil {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		return false
	}
	return req.Body == nil || req.Body == http.NoBody
}

func (c *Client) pickHealthyShard(nowNano int64, exclude int) int {
	n := len(c.pool)
	start := int(c.rr.Add(1) % uint64(n))
	fallback := -1
	for step := 0; step < n; step++ {
		i := (start + step) % n
		if i == exclude {
			continue
		}
		if fallback == -1 {
			fallback = i
		}
		if i < len(c.badUntil) && c.badUntil[i].Load() > nowNano {
			continue
		}
		return i
	}
	if fallback != -1 {
		return fallback
	}
	return start
}

func (c *Client) markShardBad(idx int) {
	if idx >= 0 && idx < len(c.badUntil) {
		c.badUntil[idx].Store(time.Now().Add(echShardCooldown).UnixNano())
	}
}

func (c *Client) clearShardBad(idx int) {
	if idx >= 0 && idx < len(c.badUntil) {
		c.badUntil[idx].Store(0)
	}
}

func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if c == nil || len(c.pool) == 0 {
		return nil, errors.New("ech client pool is empty")
	}
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	nowNano := time.Now().UnixNano()
	idx := c.pickHealthyShard(nowNano, -1)
	resp, err := c.pool[idx].Do(req)
	if err == nil {
		c.clearShardBad(idx)
		return resp, nil
	}
	if !IsCertError(err) && (req.Context() == nil || req.Context().Err() == nil) {
		c.markShardBad(idx)
	}
	if len(c.pool) < 2 || IsCertError(err) || (req.Context() != nil && req.Context().Err() != nil) || !isIdempotentNoBody(req) {
		return resp, err
	}
	// 某条 H2 分片劣化时标记冷却并切换健康分片重试一次；两次均失败时用 errors.Join 保留双错误上下文
	nextIdx := c.pickHealthyShard(time.Now().UnixNano(), idx)
	resp2, err2 := c.pool[nextIdx].Do(req)
	if err2 == nil {
		c.clearShardBad(nextIdx)
		return resp2, nil
	}
	if !IsCertError(err2) && (req.Context() == nil || req.Context().Err() == nil) {
		c.markShardBad(nextIdx)
	}
	return nil, errors.Join(err, err2)
}

func getECHClient(ipMode string, force bool) (*Client, error) {
	mode := netdial.NormalizeIPMode(ipMode)
	if mode == "" {
		mode = currentConfig().ipMode
	}
	mode = netdial.EffectiveIPMode(mode)
	// 「强行访问」必须独占一套池（见 newTransport 注释）：未校验的连接一旦与普通请求
	// 共池，后续请求就会静默跳过证书校验。
	cacheKey := mode
	if force {
		cacheKey += "|force"
	}
	clientsMu.Lock()
	if c, ok := clients[cacheKey]; ok {
		clientsMu.Unlock()
		return c, nil
	}
	hasCfg := len(lastECHConfig) > 0
	clientsMu.Unlock()

	if !hasCfg {
		ctx, cancel := context.WithTimeout(context.Background(), dohTimeout)
		cfg, err := fetchECHConfig(ctx, shellDomain)
		cancel()
		if err != nil {
			return nil, err
		}
		clientsMu.Lock()
		lastECHConfig = cfg
		clientsMu.Unlock()
	}

	clientsMu.Lock()
	defer clientsMu.Unlock()
	if c, ok := clients[cacheKey]; ok {
		return c, nil
	}
	c := newClient(lastECHConfig, mode, force)
	clients[cacheKey] = c
	return c, nil
}

// Do（方式 2）通过 DoH 解析域名与 ECH 配置，使用 Cloudflare ECH 隧道发送请求，并校验回传证书。
// 当用户开启 ECH HTTP/3 备选（默认关闭）且 HTTP/2 通道非证书错误失败时，自动回退至 HTTP/3 + ECH。
func Do(req *http.Request, ipMode ...string) (*http.Response, error) {
	mode := ""
	if len(ipMode) > 0 {
		mode = ipMode[0]
	}
	c, err := getECHClient(mode, req != nil && allowBadCert(req.Context()))
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err == nil {
		return resp, nil
	}
	if GetECHHTTP3() && !IsCertError(err) && !errors.Is(err, context.Canceled) && (req.Context() == nil || req.Context().Err() == nil) {
		rewindRequestBody(req)
		h3Resp, h3Err := doECHHTTP3(req, mode)
		if h3Err == nil {
			return h3Resp, nil
		}
		return nil, errors.Join(err, fmt.Errorf("ech h3 fallback: %w", h3Err))
	}
	return nil, err
}

// isDeterministicTLSRejectError 判断错误是否为确定性的 TLS 协议层拒绝（如 ECH 拒绝、
// remote/local TLS alert、record 协议错误等），排除超时、EOF、连接重置与网络不可达。
func isDeterministicTLSRejectError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || isIPUnreachableError(err) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	var tlsECHRej *tls.ECHRejectionError
	if errors.As(err, &tlsECHRej) {
		return true
	}
	var utlsECHRej *utls.ECHRejectionError
	if errors.As(err, &utlsECHRej) {
		return true
	}
	var tlsAlert tls.AlertError
	if errors.As(err, &tlsAlert) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, transient := range []string{"eof", "reset", "broken pipe", "forcibly closed", "closed by the remote host", "timeout", "deadline exceeded"} {
		if strings.Contains(msg, transient) {
			return false
		}
	}
	for _, pat := range []string{
		"remote error: tls:",
		"local error: tls:",
		"tls: handshake failure",
		"tls: unrecognized name",
		"tls: protocol version",
		"tls: internal error",
		"tls: illegal parameter",
		"tls: decode error",
		"tls: decrypt error",
		"tls: unexpected message",
		"tls: bad record mac",
		"tls: unsupported",
		"tls: server rejected ech",
		"tls: first record does not look like a tls handshake",
		"tls: oversized record",
	} {
		if strings.Contains(msg, pat) {
			return true
		}
	}
	return false
}

func invalidateTargetECHCache(host string) {
	host = netdial.CleanHost(host)
	cacheMu.Lock()
	delete(cache, host)
	delete(echNegCache, host)
	cacheMu.Unlock()
}

func storeTargetECHNegCache(host string) {
	now := time.Now()
	cacheMu.Lock()
	if len(echNegCache) >= maxECHNegCacheSize {
		for k, exp := range echNegCache {
			if now.After(exp) {
				delete(echNegCache, k)
			}
		}
		if len(echNegCache) >= maxECHNegCacheSize {
			for k := range echNegCache {
				delete(echNegCache, k)
				break
			}
		}
	}
	echNegCache[host] = now.Add(echNegCacheTTL)
	cacheMu.Unlock()
}

// fetchTargetECHConfig 查询目标域名自身的 HTTPS RR (type=65) ech= 配置并复用 cache，
// 带 singleflight 并发去重与 5 分钟“无 ECH 配置”负缓存，避免非 ECH 站点重复打穿 DoH。
func fetchTargetECHConfig(ctx context.Context, host string) ([]byte, error) {
	host = netdial.CleanHost(host)
	now := time.Now()
	cacheMu.Lock()
	if e, ok := cache[host]; ok && now.Before(e.expiry) {
		cfg := e.config
		cacheMu.Unlock()
		return cfg, nil
	}
	if exp, ok := echNegCache[host]; ok {
		if now.Before(exp) {
			cacheMu.Unlock()
			return nil, fmt.Errorf("no ECH config found for %s (cached)", host)
		}
		delete(echNegCache, host)
	}
	cacheMu.Unlock()

	targetECHFlightMu.Lock()
	call, inFlight := targetECHFlights[host]
	if !inFlight {
		call = &echFlightCall{done: make(chan struct{})}
		targetECHFlights[host] = call
		go func() {
			defer func() {
				targetECHFlightMu.Lock()
				delete(targetECHFlights, host)
				close(call.done)
				targetECHFlightMu.Unlock()
			}()

			qCtx, cancel := context.WithTimeout(context.Background(), dohTimeout)
			defer cancel()
			cfg, err := fetchECHConfigOnce(qCtx, host)
			if err == nil {
				cacheMu.Lock()
				delete(echNegCache, host)
				cacheMu.Unlock()
			} else if strings.Contains(err.Error(), "no ECH config found") {
				storeTargetECHNegCache(host)
			}
			call.cfg, call.err = cfg, err
		}()
	}
	targetECHFlightMu.Unlock()

	select {
	case <-call.done:
		return call.cfg, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ECHSelfDo 读取目标域名自身的 HTTPS RR (type=65) ech= 配置，直连目标 IP，
// 使用 utls.HelloGolang 指纹发起 ECH 握手（外层 SNI 由 ECHConfig 的 public_name 自动填充，
// 内层 SNI 为真实域名 host），并支持 H2/H1.1 回退与证书校验。
func ECHSelfDo(req *http.Request, ipMode ...string) (*http.Response, error) {
	mode := ""
	if len(ipMode) > 0 {
		mode = ipMode[0]
	}
	normMode := resolveEffectiveIPMode(mode)
	host := extractRequestHost(req)
	port := requestTargetPort(req)
	force := allowBadCert(req.Context())

	echCfg, err := fetchTargetECHConfig(req.Context(), host)
	if err != nil {
		return nil, fmt.Errorf("ech-self config for %s: %w", host, err)
	}
	ips, err := ResolveHostIPsByMode(req.Context(), host, normMode)
	if err != nil {
		return nil, err
	}
	ips = netdial.OrderIPsHealthyFirst(ips)
	const maxSelfECHIPAttempts = 3
	if len(ips) > maxSelfECHIPAttempts {
		ips = ips[:maxSelfECHIPAttempts]
	}
	cfgHash := sha256.Sum256(echCfg)
	cfgTag := hex.EncodeToString(cfgHash[:4])
	shard := utlsH2ShardRR.Add(1) % 2
	var lastErr error
	for i, ip := range ips {
		if req.Context() != nil && req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		if i > 0 {
			rewindRequestBody(req)
		}
		cacheKey := fmt.Sprintf("ech-self|%s|%s|%s|%s|%d", ip, host, port, cfgTag, shard)
		if force {
			cacheKey += "|force"
		}
		dialFn := func(ctx context.Context, nextProtos []string) (*utls.UConn, error) {
			if force {
				ctx = WithAllowBadCert(ctx)
			}
			rawConn, derr := (&net.Dialer{
				Timeout:   3500 * time.Millisecond,
				KeepAlive: 30 * time.Second,
			}).DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
			if derr != nil {
				return nil, derr
			}
			// ServerName 传真实域名 host，utls 配合 EncryptedClientHelloConfigList 会将
			// 外层 ClientHello SNI 设为配置里的 public_name、内层加密 SNI 设为 host。
			uCfg := &utls.Config{
				ServerName:                     host,
				EncryptedClientHelloConfigList: echCfg,
				MinVersion:                     tls.VersionTLS13,
				NextProtos:                     nextProtos,
				RootCAs:                        netdial.RootPool(),
				InsecureSkipVerify:             true,
			}
			uConn := utls.UClient(rawConn, uCfg, utls.HelloGolang)
			hsCtx, hsCancel := context.WithTimeout(ctx, 5*time.Second)
			hsErr := uConn.HandshakeContext(hsCtx)
			hsCancel()
			if hsErr != nil {
				rawConn.Close()
				if isDeterministicTLSRejectError(hsErr) {
					invalidateTargetECHCache(host)
				}
				return nil, hsErr
			}
			if cerr := validateUpstreamCert(ctx, host, uConn.ConnectionState().PeerCertificates); cerr != nil {
				rawConn.Close()
				return nil, cerr
			}
			return uConn, nil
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
		if isDeterministicTLSRejectError(err) {
			invalidateTargetECHCache(host)
		} else if isIPUnreachableError(err) {
			netdial.MarkBadIP(ip)
		}
		lastErr = err
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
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
	return nil, fmt.Errorf("ech-self all IPs failed for %s: %w", host, lastErr)
}

// InitDefault 初始化全局默认 ECH 客户端并启动后台定期刷新协程。
func InitDefault() error {
	ctx, cancel := context.WithTimeout(context.Background(), dohTimeout)
	defer cancel()
	cfg, err := fetchECHConfig(ctx, shellDomain)
	if err != nil {
		return err
	}
	clientsMu.Lock()
	lastECHConfig = cfg
	clientsMu.Unlock()
	if _, err := getECHClient("", false); err != nil {
		return err
	}
	refreshOnce.Do(func() {
		logger.SafeGo("ECH-RefreshLoop", refreshLoop)
	})
	return nil
}

func refreshLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		ctx, cancel := context.WithTimeout(context.Background(), dohTimeout)
		// 必须用 Once 版本回源：fetchECHConfig 命中缓存时返回的是同一个 slice，
		// 后面的「配置未变化就跳过重建」会让整个刷新循环永久空转，
		// 而若不做这个比较，又会每 5 分钟无理由拆一次连接池。
		echConfig, err := fetchECHConfigOnce(ctx, shellDomain)
		cancel()
		if err != nil {
			continue
		}
		clientsMu.Lock()
		if bytes.Equal(lastECHConfig, echConfig) {
			clientsMu.Unlock()
			continue
		}
		lastECHConfig = echConfig
		var oldClients []*Client
		for key, old := range clients {
			oldClients = append(oldClients, old)
			// 键可能带 "|force" 后缀，不能当 ipMode 用：按 Client 记录的原参数重建。
			clients[key] = newClient(echConfig, old.ipMode, old.force)
		}
		clientsMu.Unlock()
		for _, old := range oldClients {
			old.closeIdleConnections()
		}
		// 只回收空闲 H3 连接：强杀会把正在下载的视频/大文件在刷新边界上掐断。
		closeECHHTTP3IdleConnections()
	}
}
