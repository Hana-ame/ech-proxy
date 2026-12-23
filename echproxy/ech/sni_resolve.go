package cloudflare_ech

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"golang.org/x/net/http2"
)

// RoundTrip 统一调度上游请求通道（供 PAC 方案、443 方案、8443 方案共同复用），并在所有 HTTPS 路径核对上游证书。
func RoundTrip(req *http.Request, mode, ipMode string) (*http.Response, error) {
	normIPMode := resolveEffectiveIPMode(ipMode)
	ensureReplayableBody(req)

	if req != nil && req.URL != nil && strings.EqualFold(req.URL.Scheme, "http") {
		return PlainHTTPDo(req, normIPMode)
	}

	trimmedMode := strings.ToLower(strings.TrimSpace(mode))
	if trimmedMode == "direct" {
		return directDoFn(req, normIPMode)
	}
	if trimmedMode == "fragment" || trimmedMode == "bypass" || trimmedMode == "gfw" {
		return fragmentDoFn(req, normIPMode)
	}
	if trimmedMode == "sni" || trimmedMode == "sni-front" {
		return sniFrontDoFn(req, normIPMode)
	}
	if trimmedMode == "sni-none" {
		return sniNoneDoFn(req, normIPMode)
	}
	if trimmedMode == "ech" || trimmedMode == "ech-cf" {
		return echDoFn(req, normIPMode)
	}
	if trimmedMode == "ech-self" {
		return echSelfDoFn(req, normIPMode)
	}
	if trimmedMode == "quic" || trimmedMode == "h3" || trimmedMode == "ech-h3" {
		return quicDoFn(req, normIPMode)
	}

	host := extractRequestHost(req)
	alreadyFailed := make(map[string]error, len(AllTransportModes))

	// 1. 若当前域名已有命中的历史成功路由缓存，直接使用该模式，零并发开销
	if cached, ok := getCachedRoute(host); ok {
		resp, err := doSingleMode(req, cached, normIPMode)
		if err == nil {
			return resp, nil
		}
		if resp != nil {
			resp.Body.Close()
		}
		if req.Context() != nil && req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		// 只要不是客户端主动取消/超时，即清除失效路由缓存并记录该模式已失败，
		// 避免内部 4s/5s 握手超时（context.DeadlineExceeded）导致死缓存残留及重复试探。
		clearCachedRoute(host)
		alreadyFailed[cached] = err
		rewindRequestBody(req)
	}

	// 2. 抑制并发风暴（Singleflight / In-Flight 去重）：
	//    若当前主机名正处于探测中，等待首条探测完成并写入缓存，直接复用获胜模式。
	//    若首条探测未写入缓存或复用失败，继续走完整 4 模式探测，绝不跳过任何通道直接落入全局代理。
	routeFlightMu.Lock()
	call, inFlight := routeFlights[host]
	if inFlight {
		routeFlightMu.Unlock()
		select {
		case <-call.done:
			if cached, ok := getCachedRoute(host); ok {
				if _, tried := alreadyFailed[cached]; !tried {
					resp, err := doSingleMode(req, cached, normIPMode)
					if err == nil {
						return resp, nil
					}
					if resp != nil {
						resp.Body.Close()
					}
					if req.Context() != nil && req.Context().Err() != nil {
						return nil, req.Context().Err()
					}
					clearCachedRoute(host)
					alreadyFailed[cached] = err
					rewindRequestBody(req)
				}
			}
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	} else {
		call = &routeFlightCall{done: make(chan struct{})}
		routeFlights[host] = call
		routeFlightMu.Unlock()
		defer func() {
			routeFlightMu.Lock()
			delete(routeFlights, host)
			close(call.done)
			routeFlightMu.Unlock()
		}()
	}

	// 3. 完整穷尽所有剩余本地传输通道（direct / fragment / sni / ech），
	//    全部失败时返回 *AllModesFailedError，供上层确认后再决定是否回退全局代理。
	return probeAllModes(req, normIPMode, host, alreadyFailed)
}

func PlainHTTPDo(req *http.Request, ipMode ...string) (*http.Response, error) {
	mode := ""
	if len(ipMode) > 0 {
		mode = ipMode[0]
	}
	normMode := resolveEffectiveIPMode(mode)
	// 直接复用按协议族共享的 netdial.ClientWithIPMode（底层 TransportWithIPMode 已通过 DialContextIPMode -> ResolveIPs 做 DoH 解析），
	// 杜绝每次明文 HTTP 请求都 Clone 一份新的 http.Transport 导致连接池与协程泄漏。
	return netdial.ClientWithIPMode(normMode, netdial.OpTimeout).Do(req)
}

var (
	utlsH2ShardRR atomic.Uint64

	directClientMu sync.Mutex
	directClients  = map[string]*http.Client{}
)

// directClientFor 返回 direct 模式专用的 client。
//
// 连接池必须按「是否跳过证书校验」分成两组：证书校验回调在 client 创建时就被 tls.Config
// 与连接池固定下来，无法在每次请求时变化。若只按 ipMode 缓存，第一个带「强行访问」标记的
// 请求会决定整个池的校验策略——要么之后所有请求（含用户从未批准的）都跳过校验（污染），
// 要么用户点了「强行访问」却永远不生效（失效）。两者都是真实故障，故拆成两个池。
func directClientFor(normMode string, allowBad bool) *http.Client {
	key := normMode
	if allowBad {
		key += "|allowbad"
	}
	directClientMu.Lock()
	defer directClientMu.Unlock()
	if c, ok := directClients[key]; ok {
		return c
	}
	tr := netdial.TransportWithIPModeAndCertCheck(normMode, func(host string, peerCerts []*x509.Certificate) error {
		if allowBad {
			// 该池只服务用户已在警告页明确批准的请求。
			return nil
		}
		// 此处传 Background 是安全的：allowBad 已由池的归属决定，
		// 本分支只做真实校验，不再依赖 ctx 上的 allowBadCert 标记。
		return validateUpstreamCert(context.Background(), host, peerCerts)
	})
	c := &http.Client{
		Transport:     tr,
		Timeout:       netdial.OpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	directClients[key] = c
	return c
}

func directDo(req *http.Request, ipMode string) (*http.Response, error) {
	allowBad := false
	if req != nil {
		allowBad = allowBadCert(req.Context())
	}
	return directClientFor(resolveEffectiveIPMode(ipMode), allowBad).Do(req)
}

func modeHandler(mode string) func(*http.Request, string) (*http.Response, error) {
	switch mode {
	case "sni", "sni-front":
		return sniFrontDoFn
	case "sni-none":
		return sniNoneDoFn
	case "ech-self":
		return echSelfDoFn
	case "quic", "h3", "ech-h3":
		return quicDoFn
	case "fragment", "bypass", "gfw":
		return fragmentDoFn
	case "direct":
		return directDoFn
	default:
		return echDoFn
	}
}

func doSingleMode(req *http.Request, mode, ipMode string) (*http.Response, error) {
	return modeHandler(mode)(req, ipMode)
}

type ipCacheEntry struct {
	ips    []string
	expiry time.Time
}

type ipFlightCall struct {
	done chan struct{}
	ips  []string
	err  error
}

var (
	ipCacheMu     sync.Mutex
	ipCache       = map[string]ipCacheEntry{}
	ipFlightMu    sync.Mutex
	ipFlights     = map[string]*ipFlightCall{}
	utlsTransMu   sync.Mutex
	utlsH2Trans   = map[string]*utlsH2Entry{}
	utlsH1Clients = map[string]*utlsH1Entry{}
)

// utlsH2Entry / utlsH1Entry 为每个连接池记录最近使用时间。
// 满容量时按「最久未使用」淘汰，而不是原先的「随机删一个 + CloseIdleConnections」——
// 后者可能恰好关掉正在高频复用的主站连接池，把并发下载中的连接腰斩（issue #45）。
type utlsH2Entry struct {
	tr       *http2.Transport
	lastUsed time.Time
}

type utlsH1Entry struct {
	client   *http.Client
	lastUsed time.Time
}

func storeIPCache(cacheKey string, ips []string, ttl int) {
	if ttl < minTTL {
		ttl = minTTL
	} else if ttl > maxTTL {
		ttl = maxTTL
	}
	ipCacheMu.Lock()
	if len(ipCache) >= maxIPCacheEntries {
		now := time.Now()
		for k, v := range ipCache {
			if now.After(v.expiry) {
				delete(ipCache, k)
			}
		}
		if len(ipCache) >= maxIPCacheEntries {
			// 先清已过期条目；仍满则淘汰「最早过期」的一个（等价于最旧），
			// 不再随机删——随机淘汰可能误删热点域名解析结果（issue #45）。
			var oldestKey string
			var oldest time.Time
			for k, v := range ipCache {
				if oldestKey == "" || v.expiry.Before(oldest) {
					oldestKey, oldest = k, v.expiry
				}
			}
			if oldestKey != "" {
				delete(ipCache, oldestKey)
			}
		}
	}
	ipCache[cacheKey] = ipCacheEntry{ips: ips, expiry: time.Now().Add(time.Duration(ttl) * time.Second)}
	ipCacheMu.Unlock()
}

func ResolveHostIPs(ctx context.Context, host string) ([]string, error) {
	return ResolveHostIPsByMode(ctx, host, "")
}

func ResolveHostIPsByMode(ctx context.Context, host, ipMode string) ([]string, error) {
	host = netdial.CleanHost(host)
	normMode := resolveEffectiveIPMode(ipMode)
	if host == netdial.DefaultSiteHost {
		return netdial.ResolveDefaultSiteHost(ctx, normMode)
	}

	if parsed := net.ParseIP(host); parsed != nil {
		filtered := netdial.FilterIPsByMode([]net.IP{parsed}, normMode)
		if len(filtered) == 0 {
			return nil, fmt.Errorf("IP %s does not match ip_mode %q", host, normMode)
		}
		return filtered, nil
	}

	cacheKey := host + "|" + normMode
	ipCacheMu.Lock()
	if e, ok := ipCache[cacheKey]; ok && time.Now().Before(e.expiry) {
		ipCacheMu.Unlock()
		return e.ips, nil
	}
	ipCacheMu.Unlock()

	// Singleflight 并发合并：同一 (host, normMode) 在缓存未命中时只发起一次 DoH 解析，
	// 防止冷启动或页面并发加载数十个子资源时触发重复的 DoH 连接风暴。
	// 注意：单次解析必须使用独立的后台 Context (带 10s 超时)，绝不可直接绑定单个客户端请求的 Context！
	// 否则若首个客户端因页面跳转或取消加载而 context canceled，会导致后台 DoH 递归中断，
	// 进而让所有并发等待中的其他客户端全部收到 "no v4 record" 级联失败并污染缓存。
	ipFlightMu.Lock()
	call, inFlight := ipFlights[cacheKey]
	if !inFlight {
		call = &ipFlightCall{done: make(chan struct{})}
		ipFlights[cacheKey] = call
		go func() {
			defer func() {
				ipFlightMu.Lock()
				delete(ipFlights, cacheKey)
				close(call.done)
				ipFlightMu.Unlock()
			}()

			resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer resolveCancel()

			call.ips, call.err = doResolveHostIPs(resolveCtx, host, normMode, cacheKey)
		}()
	}
	ipFlightMu.Unlock()

	select {
	case <-call.done:
		return call.ips, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func doResolveHostIPs(ctx context.Context, host, normMode, cacheKey string) ([]string, error) {
	qtypes := []int{1}
	switch normMode {
	case "v6":
		qtypes = []int{28}
	case "dual":
		qtypes = []int{1, 28}
	}

	var ips []string
	seen := make(map[string]bool)
	ttl := 300

	for _, qt := range qtypes {
		resp, err := netdial.Retry(ctx, netdial.RetryAttempts, netdial.RetryBackoff, func() (*http.Response, error) {
			r, e := QueryDoH(ctx, host, qt)
			if e != nil && r != nil {
				r.Body.Close()
			}
			return r, e
		})
		if err == nil && resp != nil {
			if resp.StatusCode == http.StatusOK {
				var d dohResponse
				if json.NewDecoder(resp.Body).Decode(&d) == nil {
					for _, ans := range d.Answer {
						if ans.Type == qt {
							if parsed := net.ParseIP(ans.Data); parsed != nil && !parsed.IsLoopback() && !parsed.IsUnspecified() {
								for _, m := range netdial.FilterIPsByMode([]net.IP{parsed}, normMode) {
									if !seen[m] {
										seen[m] = true
										ips = append(ips, m)
										if ans.TTL > 0 && ans.TTL < ttl {
											ttl = ans.TTL
										}
									}
								}
							}
						}
					}
				}
			}
			resp.Body.Close()
		}
		// dual 的语义是「v4 优先、v6 兜底」，不是「两族都查」：
		// qtypes 顺序固定为 [A, AAAA]，A 只要有结果就直接跳出，AAAA 只在
		// 「域名没有 A 记录」（纯 v6 站点）时才被查询。别改成无条件查两族——
		// 墙内双栈域名一旦把 v6 候选交给 HappyEyeballs 竞速，遇到「有地址无路由」
		// 的网络会白等一轮超时，而 v4 本来就是通的。
		if normMode == "dual" && len(ips) > 0 {
			break
		}
	}

	if len(ips) == 0 {
		// 严格直接调用 netdial.ResolveViaBootstrapDoH（绝不可调用 netdial.ResolveIPs，否则 ResolveIPs 又会回调 DoHResolver = ResolveHostIPsByMode 造成无限相互递归导致栈与内存暴涨至 4~5GB）
		if fallbackIPs, rerr := netdial.ResolveViaBootstrapDoH(ctx, host, normMode); rerr == nil && len(fallbackIPs) > 0 {
			ips = fallbackIPs
		} else {
			if normMode != "dual" {
				return nil, fmt.Errorf("%w: no %s record for %s", ErrDNSResolveFailed, normMode, host)
			}
			return nil, fmt.Errorf("%w: no A/AAAA record for %s", ErrDNSResolveFailed, host)
		}
	}

	storeIPCache(cacheKey, ips, ttl)
	return ips, nil
}

