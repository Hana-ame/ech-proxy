package netdial

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// MarkBadIP 将近期超时或建连失败的 IP 标记进入短暂冷却期（3 分钟），后续拨号优先避开。
func MarkBadIP(ip string) {
	ip = CleanHost(ip)
	if ip == "" {
		return
	}
	now := time.Now()
	badIPMu.Lock()
	if len(badIPUntil) >= maxBadIPEntries {
		for k, exp := range badIPUntil {
			if !now.Before(exp) {
				delete(badIPUntil, k)
			}
		}
	}
	badIPUntil[ip] = now.Add(badIPCooldown)
	badIPMu.Unlock()
}

// ClearBadIP 在某 IP 成功恢复建连后立即移出冷却表。
func ClearBadIP(ip string) {
	ip = CleanHost(ip)
	if ip == "" {
		return
	}
	badIPMu.Lock()
	delete(badIPUntil, ip)
	badIPMu.Unlock()
}

// IsBadIP 报告该 IP 当前是否处于故障冷却期内。
func IsBadIP(ip string) bool {
	ip = CleanHost(ip)
	if ip == "" {
		return false
	}
	now := time.Now()
	badIPMu.Lock()
	exp, ok := badIPUntil[ip]
	if ok && !now.Before(exp) {
		delete(badIPUntil, ip)
		ok = false
	}
	badIPMu.Unlock()
	return ok
}

// OrderIPsHealthyFirst 将未处于故障冷却期的 IP 排在前面、冷却中的 IP 排到末尾（保序），
// 既避免死磕故障节点，又保留全部 IP 作为最终兜底。
func OrderIPsHealthyFirst(ips []string) []string {
	if len(ips) <= 1 {
		return append([]string(nil), ips...)
	}
	now := time.Now()
	badIPMu.Lock()
	healthy := make([]string, 0, len(ips))
	degraded := make([]string, 0)
	for _, ip := range ips {
		if exp, ok := badIPUntil[CleanHost(ip)]; ok && now.Before(exp) {
			degraded = append(degraded, ip)
		} else {
			healthy = append(healthy, ip)
		}
	}
	badIPMu.Unlock()
	return append(healthy, degraded...)
}

func dialSingleIP(ctx context.Context, ip, port string, timeout time.Duration) (net.Conn, error) {
	network := "tcp"
	if parsed := net.ParseIP(ip); parsed != nil {
		if parsed.To4() != nil {
			network = "tcp4"
		} else {
			network = "tcp6"
		}
	}
	return (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip, port))
}

// DialContextHappyEyeballs 对候选 IP 执行多路并发竞速拨号（最多并发 3 路，间隔 100ms 阶梯发起）：
//   - 健康 IP 优先（OrderIPsHealthyFirst）；
//   - 首个完成 TCP 握手的连接立即胜出返回，其余迟到连接自动关闭避免泄漏；
//   - 超时或建连失败的 IP 自动记入 3 分钟故障冷却表，避免晚高峰死磕拥塞节点。
func DialContextHappyEyeballs(ctx context.Context, ips []string, port string, timeout time.Duration) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, fmt.Errorf("no candidate IPs to dial port %s", port)
	}
	if timeout <= 0 {
		timeout = DialTimeout
	}
	ordered := OrderIPsHealthyFirst(ips)
	if len(ordered) == 1 {
		conn, err := dialSingleIP(ctx, ordered[0], port, timeout)
		if err != nil {
			if ctx.Err() == nil {
				MarkBadIP(ordered[0])
			}
			return nil, err
		}
		ClearBadIP(ordered[0])
		return conn, nil
	}

	raceCount := len(ordered)
	if raceCount > happyEyeballsMaxParallel {
		raceCount = happyEyeballsMaxParallel
	}

	type dialResult struct {
		conn net.Conn
		ip   string
		err  error
	}
	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	resCh := make(chan dialResult, raceCount)
	for i := 0; i < raceCount; i++ {
		targetIP := ordered[i]
		delay := time.Duration(i) * happyEyeballsStagger
		go func() {
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-raceCtx.Done():
					timer.Stop()
					resCh <- dialResult{ip: targetIP, err: raceCtx.Err()}
					return
				}
			}
			conn, err := dialSingleIP(raceCtx, targetIP, port, timeout)
			if err != nil {
				if raceCtx.Err() == nil {
					MarkBadIP(targetIP)
				}
				resCh <- dialResult{ip: targetIP, err: err}
				return
			}
			resCh <- dialResult{conn: conn, ip: targetIP}
		}()
	}

	var lastErr error
	var winner net.Conn
	for i := 0; i < raceCount; i++ {
		r := <-resCh
		if r.err == nil && r.conn != nil {
			if winner == nil {
				winner = r.conn
				ClearBadIP(r.ip)
				raceCancel()
			} else {
				_ = r.conn.Close()
			}
		} else if r.err != nil {
			lastErr = r.err
		}
	}
	if winner != nil {
		return winner, nil
	}

	// 若前 raceCount 个并发候选全败，继续顺延尝试剩余候选 IP。
	for i := raceCount; i < len(ordered); i++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err := dialSingleIP(ctx, ordered[i], port, timeout)
		if err == nil {
			ClearBadIP(ordered[i])
			return conn, nil
		}
		if ctx.Err() == nil {
			MarkBadIP(ordered[i])
		}
		lastErr = err
	}
	return nil, lastErr
}

func DialContextIPMode(ctx context.Context, host, port, mode string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = DialTimeout
	}
	norm := EffectiveIPMode(mode)
	resolveCtx, cancel := context.WithTimeout(ctx, DoHTimeout)
	ips, err := ResolveIPs(resolveCtx, host, norm)
	cancel()
	if err != nil {
		return nil, err
	}
	return DialContextHappyEyeballs(ctx, ips, port, timeout)
}

func Transport() *http.Transport {
	return TransportWithIPMode(DefaultIPMode)
}

func TransportWithIPMode(mode string) *http.Transport {
	norm := EffectiveIPMode(mode)
	ipTransportMu.Lock()
	defer ipTransportMu.Unlock()
	if tr, ok := ipTransports[norm]; ok {
		return tr
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return DialContextIPMode(ctx, host, port, norm, DialTimeout)
		},
		TLSClientConfig:       &tls.Config{RootCAs: getRootPool()},
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		MaxConnsPerHost:       64,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	ipTransports[norm] = tr
	return tr
}

func TransportWithIPModeAndCertCheck(mode string, certCheck func(host string, peerCerts []*x509.Certificate) error) *http.Transport {
	// 这里绝不能把 "dual" 夹成 DefaultIPMode。
	// EffectiveIPMode 已经做过归一化（未知/空值 → v4），所以早先那三行
	// `if norm != "v4" && norm != "v6" { norm = DefaultIPMode }` 唯一真实效果就是
	// 把 dual 悄悄改成 v4：直连路径（directDo）下，纯 IPv6 站点在 dual 模式下
	// 必然解析失败（FilterIPsByMode 把 AAAA 全滤掉 → "no A record"）。
	// 保留 dual 后，解析仍走 netdial.DoHResolver = ech.ResolveHostIPsByMode，
	// 而 doResolveHostIPs 对 dual 已是「先查 A，拿到结果就不再查 AAAA」，
	// 于是直连侧自动继承同一套 v4 优先语义，同时补上「无 A 记录时查 AAAA」的兜底。
	norm := EffectiveIPMode(mode)
	return &http.Transport{
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// direct 是智能探测的首选通道，建连与 TLS 握手必须快速失败（3s TCP + 4s TLS），
			// 遇到 GFW 黑洞或 SNI 静默丢包时立即让位给 fragment 与 sni/ech 竞速，避免拖慢首包或触发超时。
			rawConn, err := DialContextIPMode(ctx, host, port, norm, 3*time.Second)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(rawConn, &tls.Config{
				ServerName:         host,
				InsecureSkipVerify: certCheck != nil,
				MinVersion:         tls.VersionTLS12,
				NextProtos:         []string{"h2", "http/1.1"},
			})
			hsCtx, hsCancel := context.WithTimeout(ctx, 4*time.Second)
			hsErr := tlsConn.HandshakeContext(hsCtx)
			hsCancel()
			if hsErr != nil {
				_ = tlsConn.Close()
				return nil, hsErr
			}
			if certCheck != nil {
				if cerr := certCheck(host, tlsConn.ConnectionState().PeerCertificates); cerr != nil {
					_ = tlsConn.Close()
					return nil, cerr
				}
			}
			return tlsConn, nil
		},
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 8,
		MaxConnsPerHost:     64,
		IdleConnTimeout:     15 * time.Second,
		ForceAttemptHTTP2:   true,
	}
}

func Client(timeout time.Duration) *http.Client {
	return ClientWithIPMode(DefaultIPMode, timeout)
}

func ClientWithIPMode(mode string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: TransportWithIPMode(mode),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type gitHubProxyTransport struct {
	base http.RoundTripper
}

func (g *gitHubProxyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req != nil && req.URL != nil {
		if GitHubRoundTripper != nil {
			resp, err := GitHubRoundTripper(req)
			if err == nil && resp != nil {
				return resp, nil
			}
		}
	}
	if g.base != nil {
		return g.base.RoundTrip(req)
	}
	return http.DefaultTransport.RoundTrip(req)
}

// isGitHubResourceURL 按**主机名**判定 URL 是否指向 GitHub。
//
// 不能用整串 substring 判定：DefaultUpstreamConfigURL 的查询串里带有
// proxy_host=raw.githubusercontent.com，按 substring 判定会把非 GitHub 资源
// 也送进镜像竞速——给镜像前缀一个非 GitHub URL 只会得到 404/超时。实证
// （v3.5.25 CI 产物 function 测试）：同一 config URL，amd64 check 2.3s 成功、
// -check-config 18.8s 失败、386 check 15.8s 失败、hosts-print 时好时坏
// （48 条目 vs 缓存 15 条目），全部由这一次误判引发。
func isGitHubResourceURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "github.com" || strings.HasSuffix(host, ".github.com") ||
		host == "githubusercontent.com" || strings.HasSuffix(host, ".githubusercontent.com")
}

// gitHubFetchCandidates 返回 GitHub 资源的竞速候选列表，顺序即优先级。
//
// 国内加速镜像一律排在直连之前：实证（2026-10-22，Windows/国内网络，
// 见 RELEASE.md v3.5.24 与 updtest 诊断 exe）直连 github.com:443 在 TCP 层
// 即被阻断（i/o timeout），而镜像可达。直连保留在末位——海外用户没有
// 镜像时它仍是唯一通路，且排在最后不会给国内用户增加任何等待。
//
// ghproxy.imciel.com 置首位：实证（2026-10-22，v3.5.24 端到端实测）它是国内
// 唯一能真正完成下载的镜像——amd64 资产 41s 成功、386 冷资产 112s 超时失败，
// 两次都只有它进入实质传输。二进制竞速并发度只有 3，排第 4 的候选要先等槽位：
// 386 实测白白等待 22s 后自身 90s candTimeout 即耗尽。置首位后它 t=0 占槽，
// 拿满单候选超时预算；竞速语义不变——其他网络上最快的成功候选仍然先返回。
//
// 该顺序是硬性契约：二进制下载的并发度只有 3，一旦某个"挂死但排前面"的
// 候选占住槽位，唯一可用镜像就会被饿死（总超时先到）。TestGitHubFetchCandidatesOrder
// 锁定此顺序，回归即红。
func gitHubFetchCandidates(rawURL string) []string {
	return []string{
		"https://ghproxy.imciel.com/" + rawURL,
		"https://gh-proxy.com/" + rawURL,
		"https://ghfast.top/" + rawURL,
		"https://gh.llkk.cc/" + rawURL,
		rawURL,
	}
}

func FetchBytes(rawURL string) ([]byte, error) {
	if strings.HasPrefix(rawURL, "file://") {
		return os.ReadFile(strings.TrimPrefix(rawURL, "file://"))
	}
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		if data, err := os.ReadFile(rawURL); err == nil {
			return data, nil
		}
	}
	client := &http.Client{
		Timeout:   OpTimeout,
		Transport: TransportWithIPMode(DefaultIPMode),
	}

	// 针对 GitHub 资源（按主机名判定，见 isGitHubResourceURL——整串 substring 会把
	// 查询串里带 github 主机名的非 GitHub 资源误送进竞速），国内直连经常被 GFW
	// 阻断或 DNS 污染，并发竞速国内加速镜像源与直连（FragmentDo 绕过 GFW）
	if isGitHubResourceURL(rawURL) {
		type fetchResult struct {
			target string
			data   []byte
			err    error
		}
		candidates := gitHubFetchCandidates(rawURL)

		isBinary := strings.HasSuffix(rawURL, ".exe") || strings.HasSuffix(rawURL, ".zip") ||
			strings.HasSuffix(rawURL, ".tar.gz") || strings.HasSuffix(rawURL, ".bin")
		candTimeout := 25 * time.Second
		overallTimeout := 45 * time.Second
		var maxReadBytes int64 = 8 << 20
		maxConcurrent := len(candidates)
		if isBinary {
			// 冷资产镜像拉取实测 >90s：v3.5.24 386 资产在 imciel 上 112s 才超时
			// （其中 22s 浪费在等槽位，见 RELEASE.md v3.5.25）。单候选预算
			// 90s->150s、总预算 180s->300s，给镜像的回源拉取留足时间。
			candTimeout = 150 * time.Second
			overallTimeout = 300 * time.Second
			maxReadBytes = 64 << 20
			// 二进制大文件限制并发下载数，避免多个镜像同时在内存缓冲数十 MB 的可执行文件。
			// 必须 >= 3：实证（2026-10-22，Windows/国内网络）4 个镜像中只有 ghproxy.imciel.com
			// 能真正完成下载，若只放行 2 路，排在前面的挂死候选各占槽，唯一可用镜像
			// 永远抢不到槽，总超时先到——更新下载 100% 失败（见 RELEASE.md v3.5.24）。
			maxConcurrent = 3
		}

		sem := make(chan struct{}, maxConcurrent)
		ch := make(chan fetchResult, len(candidates))
		raceCtx, raceCancel := context.WithTimeout(context.Background(), overallTimeout)
		defer raceCancel()

		ghClient := &http.Client{
			Transport: &gitHubProxyTransport{
				base: TransportWithIPMode(DefaultIPMode),
			},
		}

		for _, cand := range candidates {
			go func(target string) {
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-raceCtx.Done():
					ch <- fetchResult{target: target, err: raceCtx.Err()}
					return
				}

				cCtx, cCancel := context.WithTimeout(raceCtx, candTimeout)
				defer cCancel()

				req, err := http.NewRequestWithContext(cCtx, http.MethodGet, target, nil)
				if err != nil {
					ch <- fetchResult{target: target, err: err}
					return
				}
				req.Header.Set("User-Agent", "ech-proxy-updater")
				resp, err := ghClient.Do(req)
				if err != nil {
					ch <- fetchResult{target: target, err: err}
					return
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					ch <- fetchResult{target: target, err: fmt.Errorf("unexpected status: %s", resp.Status)}
					return
				}
				b, err := io.ReadAll(io.LimitReader(resp.Body, maxReadBytes))
				if err == nil && len(b) > 0 {
					ch <- fetchResult{target: target, data: b, err: nil}
				} else {
					if err == nil {
						err = fmt.Errorf("empty body from %s", target)
					}
					ch <- fetchResult{target: target, err: err}
				}
			}(cand)
		}

		var lastErr error
		for i := 0; i < len(candidates); i++ {
			select {
			case res := <-ch:
				if res.err == nil && len(res.data) > 0 {
					raceCancel()
					return res.data, nil
				}
				lastErr = res.err
			case <-raceCtx.Done():
				if lastErr == nil {
					lastErr = raceCtx.Err()
				}
				return nil, fmt.Errorf("fetch %s timed out after %v: %w", rawURL, overallTimeout, lastErr)
			}
		}
		return nil, lastErr
	}

	return fetchWithClient(client, rawURL)
}

func fetchWithClient(client *http.Client, targetURL string) ([]byte, error) {
	resp, err := Retry(context.Background(), RetryAttempts, RetryBackoff, func() (*http.Response, error) {
		r, e := client.Get(targetURL)
		if e != nil && r != nil {
			r.Body.Close()
		}
		return r, e
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status: %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

func Retry[T any](ctx context.Context, attempts int, backoff time.Duration, fn func() (T, error)) (T, error) {
	var zero T
	var last error
	if attempts <= 0 {
		attempts = 1
	}
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		if i > 0 {
			t := time.NewTimer(backoff)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return zero, ctx.Err()
			}
		}
		v, err := fn()
		if err == nil {
			return v, nil
		}
		last = err
	}
	return zero, last
}
