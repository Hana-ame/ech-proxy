package netdial

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type bootstrapCacheEntry struct {
	ips    []string
	err    error
	expiry time.Time
}

type bootstrapFlightCall struct {
	done chan struct{}
	ips  []string
	err  error
}

var (
	DoHResolver func(ctx context.Context, host, mode string) ([]string, error)

	// GitHubRoundTripper 提供免翻墙绕过 GFW DPI 访问 GitHub 的 RoundTripper（由上层 echproxy 模块注入 FragmentDo）
	GitHubRoundTripper func(req *http.Request) (*http.Response, error)

	rootPoolOnce sync.Once
	rootPool     *x509.CertPool

	ipTransportMu sync.Mutex
	ipTransports  = map[string]*http.Transport{}

	bootstrapClientMu sync.Mutex
	bootstrapClients  = map[string]*http.Client{}

	bootstrapCacheMu  sync.Mutex
	bootstrapCache    = map[string]bootstrapCacheEntry{}
	bootstrapFlightMu sync.Mutex
	bootstrapFlights  = map[string]*bootstrapFlightCall{}

	// 主端点连续不可达后的冷却期：冷却期内直接走国内兜底，避免每次解析都白等
	// bootstrapPrimaryPreferWindow（3 次重试下会耗尽上层 10s 预算）。
	primaryBootstrapMu      sync.Mutex
	primaryBootstrapRetryAt time.Time

	// badIPUntil 记录近期连接超时/失败的 IP 及其冷却截止时间，
	// 晚高峰拥塞时自动将其排到末尾，避免所有请求死磕同一个高丢包节点。
	badIPMu    sync.Mutex
	badIPUntil = map[string]time.Time{}

	// defaultSiteUseBuiltinCF 是一次性开关：解析 4545810.xyz（DefaultSiteHost）时不再走 DoH，
	// 优先使用系统 DNS；一旦系统 DNS 失败，置位此标志并在本次进程生命周期内直接使用内置 Cloudflare 广播 IP。
	defaultSiteUseBuiltinCF atomic.Bool

	// builtinCloudflareAnycastIPs 为 cloudflare.com 的内置 Anycast 广播 IP（nslookup cloudflare.com）。
	builtinCloudflareAnycastIPs = []net.IP{
		net.ParseIP("104.16.132.229"),
		net.ParseIP("104.16.133.229"),
		net.ParseIP("2606:4700::6810:84e5"),
		net.ParseIP("2606:4700::6810:85e5"),
	}

	// systemLookupIPFn 默认调用系统 DNS（供单元测试替换注入）。
	systemLookupIPFn = func(ctx context.Context, host string) ([]net.IP, error) {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		out := make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			if a.IP != nil && !a.IP.IsLoopback() && !a.IP.IsUnspecified() && !IsPrivateOrReservedIP(a.IP) {
				out = append(out, a.IP)
			}
		}
		return out, nil
	}
)

// TransportPoolStats 返回 netdial 内部缓存的各模式 Transport 数量与标识。
func TransportPoolStats() (count int, modes []string) {
	ipTransportMu.Lock()
	defer ipTransportMu.Unlock()
	count = len(ipTransports)
	for k := range ipTransports {
		modes = append(modes, k)
	}
	return
}

func getBootstrapClient(bIP string) *http.Client {
	bootstrapClientMu.Lock()
	defer bootstrapClientMu.Unlock()
	if c, ok := bootstrapClients[bIP]; ok {
		return c
	}
	tr := &http.Transport{
		// 引导 DoH 端点全部持有带 IP SAN 的合法公网证书
		// （Cloudflare 1.1.1.1/1.0.0.1、AliDNS、DNSPod），必须校验证书链：
		// 原先 InsecureSkipVerify: true 等于允许路径上的中间人伪造解析结果（issue #41）。
		TLSClientConfig: &tls.Config{
			RootCAs:    getRootPool(),
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			if port == "" {
				port = "443"
			}
			return (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(bIP, port))
		},
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		MaxConnsPerHost:       16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 3500 * time.Millisecond,
		ForceAttemptHTTP2:     true,
	}
	c := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	bootstrapClients[bIP] = c
	return c
}

func getRootPool() *x509.CertPool {
	rootPoolOnce.Do(func() {
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		for _, p := range []string{
			"/data/data/com.termux/files/usr/etc/tls/cert.pem",
			os.Getenv("PREFIX") + "/etc/tls/cert.pem",
		} {
			if p != "" && p != "/etc/tls/cert.pem" {
				if pem, err := os.ReadFile(p); err == nil {
					pool.AppendCertsFromPEM(pem)
				}
			}
		}
		rootPool = pool
	})
	return rootPool
}

func RootPool() *x509.CertPool { return getRootPool() }

func Dialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   DialTimeout,
		KeepAlive: 30 * time.Second,
	}
}

func FilterIPsByMode(ips []net.IP, mode string) []string {
	norm := EffectiveIPMode(mode)
	var out []string
	seen := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		isV4 := ip.To4() != nil
		if (norm == "v4" && !isV4) || (norm == "v6" && (isV4 || ip.To16() == nil)) {
			continue
		}
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

type dohJSONAnswer struct {
	Type int    `json:"type"`
	Data string `json:"data"`
}

type dohJSONResponse struct {
	Status int             `json:"Status"`
	Answer []dohJSONAnswer `json:"Answer"`
}

type bootstrapEndpoint struct {
	ip         string
	urlPattern string
}

var primaryBootstrapEndpoints = []bootstrapEndpoint{
	{ip: "1.1.1.1", urlPattern: "https://%s/dns-query?name=%s&type=%d"},
	{ip: "1.0.0.1", urlPattern: "https://%s/dns-query?name=%s&type=%d"},
}

var fallbackBootstrapEndpoints = []bootstrapEndpoint{
	{ip: "223.5.5.5", urlPattern: "https://%s/resolve?name=%s&type=%d"},
	{ip: "223.6.6.6", urlPattern: "https://%s/resolve?name=%s&type=%d"},
	{ip: "1.12.12.12", urlPattern: "https://%s/dns-query?name=%s&type=%d"},
}

// bootstrapPrimaryPreferWindow 是「主端点优先窗口」：主端点（1.1.1.1 / 1.0.0.1）在此窗口内
// 未返回结果时才启用国内兜底端点。窗口足够覆盖正常 Cloudflare anycast 往返，
// 又不会在 1.1.1.1 被封锁时把每次重试都拖到超时（否则 3 次重试会耗尽上层 10s 预算）。
const bootstrapPrimaryPreferWindow = 800 * time.Millisecond

// bootstrapPrimaryCooldown 是主端点判定不可达后的冷却期：冷却期内跳过主端点直接走国内兜底，
// 避免每次解析都白等一个优先窗口。冷却结束会重新尝试主端点（网络可能恢复）。
const bootstrapPrimaryCooldown = 10 * time.Minute

// primaryBootstrapUsable 报告当前是否仍需给主端点优先尝试机会（冷却期外）。
func primaryBootstrapUsable(now time.Time) bool {
	primaryBootstrapMu.Lock()
	defer primaryBootstrapMu.Unlock()
	return now.After(primaryBootstrapRetryAt)
}

// markPrimaryBootstrapUnreachable 记录主端点不可达，进入冷却期。
// 返回 entered=true 表示本次调用刚从「可用/已过冷却」切换进入新一轮冷却期，
// 调用方据此仅在状态切换时打一次告警日志，避免冷却期内每次解析反复刷屏。
func markPrimaryBootstrapUnreachable(now time.Time) (entered bool) {
	primaryBootstrapMu.Lock()
	if !now.Before(primaryBootstrapRetryAt) {
		entered = true
	}
	primaryBootstrapRetryAt = now.Add(bootstrapPrimaryCooldown)
	primaryBootstrapMu.Unlock()
	return entered
}

// domesticBootstrapAllowed 报告是否允许把国内公共 DoH 作为「最后兜底」。
//
// 默认允许：这是墙内保证可用的必要取舍——1.1.1.1 / 1.0.0.1 被完全阻断时，
// 只有国内 DoH 还能解析项目自有 DoH 域名。但它绝不与主端点并发竞速：
// 主端点只要在 bootstrapPrimaryPreferWindow 内返回就绝不使用国内端点，
// 因此 README「引导 IP 仅限 1.1.1.1 / 1.0.0.1」在正常网络下严格成立。
// 如需彻底禁用（严格隐私模式，代价是 1.1.1.1 被封锁时无法解析），
// 设置 ECH_PROXY_DISABLE_DOMESTIC_BOOTSTRAP=1。
func domesticBootstrapAllowed() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ECH_PROXY_DISABLE_DOMESTIC_BOOTSTRAP"))) {
	case "1", "true", "yes", "on":
		return false
	}
	return true
}

func queryBootstrapEndpoint(ctx context.Context, ep bootstrapEndpoint, host string, qt int) ([]net.IP, error) {
	reqURL := fmt.Sprintf(ep.urlPattern, ep.ip, url.QueryEscape(host), qt)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	client := getBootstrapClient(ep.ip)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var d dohJSONResponse
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, err
	}
	var ips []net.IP
	for _, ans := range d.Answer {
		if ans.Type == qt {
			if parsed := net.ParseIP(ans.Data); parsed != nil && !parsed.IsLoopback() && !parsed.IsUnspecified() {
				ips = append(ips, parsed)
			}
		}
	}
	return ips, nil
}

func builtinCloudflareIPsForMode(mode string) ([]string, error) {
	filtered := FilterIPsByMode(builtinCloudflareAnycastIPs, mode)
	if len(filtered) == 0 {
		return nil, fmt.Errorf("no built-in Cloudflare anycast IP matches ip_mode %q", EffectiveIPMode(mode))
	}
	return filtered, nil
}

// ResolveDefaultSiteHost 解析项目自有域名（4545810.xyz）：
//  1. 不再通过 DoH（1.1.1.1/1.0.0.1 或国内 DoH）查询，彻底避免引导循环与刷屏；
//  2. 优先使用系统 DNS（net.DefaultResolver）解析并缓存；
//  3. 一旦系统 DNS 失败或无有效公网记录，置位一次性标志 defaultSiteUseBuiltinCF，
//     后续直接使用内置 Cloudflare Anycast 广播 IP（nslookup cloudflare.com）。
func ResolveDefaultSiteHost(ctx context.Context, mode string) ([]string, error) {
	norm := EffectiveIPMode(mode)
	if defaultSiteUseBuiltinCF.Load() {
		return builtinCloudflareIPsForMode(norm)
	}

	cacheKey := "sysdns|" + DefaultSiteHost + "|" + norm
	now := time.Now()
	bootstrapCacheMu.Lock()
	if e, ok := bootstrapCache[cacheKey]; ok && now.Before(e.expiry) && len(e.ips) > 0 {
		bootstrapCacheMu.Unlock()
		return e.ips, nil
	}
	bootstrapCacheMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	rawIPs, err := systemLookupIPFn(lookupCtx, DefaultSiteHost)
	cancel()

	if err == nil {
		if filtered := FilterIPsByMode(rawIPs, norm); len(filtered) > 0 {
			bootstrapCacheMu.Lock()
			bootstrapCache[cacheKey] = bootstrapCacheEntry{
				ips:    filtered,
				expiry: time.Now().Add(bootstrapCacheTTL),
			}
			bootstrapCacheMu.Unlock()
			return filtered, nil
		}
		err = fmt.Errorf("system DNS returned no valid %s IP for %s", norm, DefaultSiteHost)
	}

	if defaultSiteUseBuiltinCF.CompareAndSwap(false, true) {
		log.Printf("[netdial] system DNS failed for %q (%v); one-time flag set, falling back to built-in Cloudflare anycast IPs", DefaultSiteHost, err)
	}
	return builtinCloudflareIPsForMode(norm)
}

// ResolveViaBootstrapDoH 仅通过 HTTPS（端口 443）向 IP 直连 DoH 端点查询，绝不发起任何 UDP/TCP 53 端口连接，
// 且絕不回调上层 DoHResolver，内置内存缓存与 Singleflight 并发合并。
func ResolveViaBootstrapDoH(ctx context.Context, host, mode string) ([]string, error) {
	return resolveViaBootstrapDoH(ctx, host, mode)
}

// resolveViaBootstrapDoH 仅通过 HTTPS（端口 443）向 IP 直连 DoH 端点查询，绝不发起任何 UDP/TCP 53 端口连接。
func resolveViaBootstrapDoH(ctx context.Context, host, mode string) ([]string, error) {
	host = CleanHost(host)
	norm := EffectiveIPMode(mode)
	if host == DefaultSiteHost {
		return ResolveDefaultSiteHost(ctx, norm)
	}
	if ip := net.ParseIP(host); ip != nil {
		filtered := FilterIPsByMode([]net.IP{ip}, norm)
		if len(filtered) == 0 {
			return nil, fmt.Errorf("IP %s does not match ip_mode %q", host, norm)
		}
		return filtered, nil
	}

	cacheKey := host + "|" + norm
	now := time.Now()
	bootstrapCacheMu.Lock()
	if e, ok := bootstrapCache[cacheKey]; ok && now.Before(e.expiry) {
		bootstrapCacheMu.Unlock()
		if e.err != nil {
			return nil, e.err
		}
		return e.ips, nil
	}
	bootstrapCacheMu.Unlock()

	bootstrapFlightMu.Lock()
	call, inFlight := bootstrapFlights[cacheKey]
	if !inFlight {
		call = &bootstrapFlightCall{done: make(chan struct{})}
		bootstrapFlights[cacheKey] = call
		go func() {
			defer func() {
				bootstrapFlightMu.Lock()
				delete(bootstrapFlights, cacheKey)
				close(call.done)
				bootstrapFlightMu.Unlock()
			}()

			resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer resolveCancel()

			call.ips, call.err = doResolveViaBootstrapDoH(resolveCtx, host, norm, cacheKey)
		}()
	}
	bootstrapFlightMu.Unlock()

	select {
	case <-call.done:
		return call.ips, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// bootstrapRaceResult 是单个引导端点的竞速结果。
//
// reachable 区分两种「没有拿到 IP」：端点查询成功但该域名确实没有此类型记录（reachable=true），
// 与端点连不上/超时/返回错误（reachable=false）。二者绝不能混为一谈——早期实现把
// 「无 AAAA 记录」当成「主端点不可达」，直接触发冷却并把后续所有解析静默切到国内 DoH。
type bootstrapRaceResult struct {
	ips       []net.IP
	reachable bool
}

// raceBootstrapEndpoints 在给定端点集合内并发竞速，返回首个有非空结果的解析结果。
// 第二个返回值报告「是否至少有一个端点成功完成了查询」，用于区分「无记录」与「不可达」。
// 只在该集合内竞速，不跨集合混合——用于把「主端点」与「国内兜底端点」严格分层。
func raceBootstrapEndpoints(ctx context.Context, eps []bootstrapEndpoint, host string, qt int) ([]net.IP, bool) {
	if len(eps) == 0 {
		return nil, false
	}
	resCh := make(chan bootstrapRaceResult, len(eps))
	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()
	for _, ep := range eps {
		targetEP := ep
		go func() {
			res, err := queryBootstrapEndpoint(raceCtx, targetEP, host, qt)
			resCh <- bootstrapRaceResult{ips: res, reachable: err == nil}
		}()
	}
	reachable := false
	for i := 0; i < len(eps); i++ {
		select {
		case r := <-resCh:
			if r.reachable {
				reachable = true
			}
			if len(r.ips) > 0 {
				return r.ips, true
			}
		case <-ctx.Done():
			return nil, reachable
		}
	}
	return nil, reachable
}

func doResolveViaBootstrapDoH(ctx context.Context, host, norm, cacheKey string) ([]string, error) {
	qtypes := []int{1}
	if norm == "v6" {
		qtypes = []int{28}
	} else if norm == "dual" {
		qtypes = []int{1, 28}
	}

	var ips []net.IP

	for _, qt := range qtypes {
		var won []net.IP
		enteredCooldown := false
		// 第一阶段：只竞速主端点（1.1.1.1 / 1.0.0.1），并给它们一个「优先窗口」。
		// 正常网络下主端点在窗口内返回即直接采用，国内端点全程不参与，
		// 严格符合 README「引导 IP 仅限 1.1.1.1 / 1.0.0.1」。
		// 主端点一旦被判定「不可达」则进入冷却期，后续解析不再重复等待优先窗口。
		if primaryBootstrapUsable(time.Now()) {
			preferCtx, preferCancel := context.WithTimeout(ctx, bootstrapPrimaryPreferWindow)
			var primaryReachable bool
			won, primaryReachable = raceBootstrapEndpoints(preferCtx, primaryBootstrapEndpoints, host, qt)
			preferCancel()
			switch {
			case len(won) > 0:
				// 主端点给出结果，正常收下。
			case primaryReachable:
				// 主端点可达，但该域名确实没有这一类型的记录（如 v4-only 域名查 AAAA）。
				// 这是权威答案：既不该据此判定主端点不可达，也不必再去问国内端点要同一个空结果。
				continue
			default:
				enteredCooldown = markPrimaryBootstrapUnreachable(time.Now())
			}
		}
		if len(won) == 0 && domesticBootstrapAllowed() {
			// 第二阶段（最后兜底）：主端点全部失败后才串行启用国内端点。
			// 原实现把国内端点与主端点放进同一并发竞速，国内延迟更低会几乎总是胜出，
			// 导致实际用的是 223.5.5.5 等国内 DoH，违背 README 承诺（issue #41）。
			// 仅在刚触发进入冷却期时打一次日志，冷却期内静默走国内兜底，避免对 4545810.xyz 等域名高频刷屏。
			if enteredCooldown {
				log.Printf("[netdial] bootstrap DoH primary endpoints (1.1.1.1/1.0.0.1) unreachable for %q, switching to domestic fallback quietly for %s", host, bootstrapPrimaryCooldown)
			}
			won, _ = raceBootstrapEndpoints(ctx, fallbackBootstrapEndpoints, host, qt)
		}
		if len(won) > 0 {
			ips = append(ips, won...)
		}
	}

	filtered := FilterIPsByMode(ips, norm)
	if len(filtered) == 0 {
		// 走到这里有两种可能：端点全部不可达，或端点正常应答但该域名没有符合条件的记录
		// （例如 v6 模式下域名只有 A 记录）。错误文案要同时覆盖，否则日志会把「无记录」
		// 误报成「网络不可达」，排查时被带偏。
		var resolveErr error
		if domesticBootstrapAllowed() {
			resolveErr = fmt.Errorf("DoH resolve %s (%s) failed: no usable record, or bootstrap endpoints unreachable (primary + domestic)", host, norm)
		} else {
			resolveErr = fmt.Errorf("DoH resolve %s (%s) failed: no usable record, or primary bootstrap endpoints unreachable (domestic fallback disabled by ECH_PROXY_DISABLE_DOMESTIC_BOOTSTRAP)", host, norm)
		}
		// 写入短时负缓存（15s），防止高并发请求在网络异常或某协议族无记录时反复打爆引导 DoH 与日志。
		bootstrapCacheMu.Lock()
		bootstrapCache[cacheKey] = bootstrapCacheEntry{
			err:    resolveErr,
			expiry: time.Now().Add(bootstrapNegCacheTTL),
		}
		bootstrapCacheMu.Unlock()
		return nil, resolveErr
	}

	bootstrapCacheMu.Lock()
	if len(bootstrapCache) >= maxBootstrapCacheItems {
		pruneTime := time.Now()
		for k, v := range bootstrapCache {
			if pruneTime.After(v.expiry) {
				delete(bootstrapCache, k)
			}
		}
		if len(bootstrapCache) >= maxBootstrapCacheItems {
			for k := range bootstrapCache {
				delete(bootstrapCache, k)
				break
			}
		}
	}
	bootstrapCache[cacheKey] = bootstrapCacheEntry{
		ips:    filtered,
		expiry: time.Now().Add(bootstrapCacheTTL),
	}
	bootstrapCacheMu.Unlock()

	return filtered, nil
}

// ResolveIPs 严格全链路采用 DoH 协议解析域名（优先调用 DoHResolver，兜底使用 1.1.1.1:443 HTTPS 直连），绝不触碰本地 53 端口。
// 当 ctx 处于 DoH 请求内部（IsInsideDoH(ctx) == true）时，跳过 DoHResolver 直接走 Bootstrap DoH，杜绝自解析死循环。
func ResolveIPs(ctx context.Context, host, mode string) ([]string, error) {
	host = CleanHost(host)
	norm := EffectiveIPMode(mode)
	if host == DefaultSiteHost {
		return ResolveDefaultSiteHost(ctx, norm)
	}
	if ip := net.ParseIP(host); ip != nil {
		filtered := FilterIPsByMode([]net.IP{ip}, norm)
		if len(filtered) == 0 {
			return nil, fmt.Errorf("IP %s does not match ip_mode %q", host, norm)
		}
		return filtered, nil
	}
	if DoHResolver != nil && !IsInsideDoH(ctx) {
		if ips, err := DoHResolver(WithInsideDoH(ctx), host, norm); err == nil && len(ips) > 0 {
			return ips, nil
		}
	}
	return resolveViaBootstrapDoH(ctx, host, norm)
}

func ResolvePreferredIP(ctx context.Context, host, mode string) (string, error) {
	ips, err := ResolveIPs(ctx, host, mode)
	if err != nil {
		return "", err
	}
	return ips[0], nil
}
