package cloudflare_ech

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

const (
	routeCacheTTL      = 30 * time.Minute
	maxSNICacheEntries = 256
	maxIPCacheEntries  = 1024
	maxRouteEntries    = 1024
)

var (
	defaultSNIIndex         uint64
	windowsUpdateSubdomains = []string{
		"update",
		"download",
		"www",
		"ctldl",
		"tsfe",
		"msdl",
	}
	windowsUpdateIndex uint64

	// DefaultSNIDomains 是一组在国内完全不受影响、属于全球大型主流云与基础服务（Apple、Microsoft、Windows Update 等）的高信誉域名。
	// 当未指定自定义伪装 SNI 时，按轮询（Round-Robin）顺序轮换使用这些域名作为 TLS ClientHello 的伪装 ServerName，绝不留空。
	DefaultSNIDomains = []string{
		"apple.com",
		"icloud.com",
		"msa.apple.com",
		"microsoft.com",
		"azure.microsoft.com",
		"*.windowsupdate.com",
	}
)

// NextDefaultSNIServerName 线程安全地按轮询（Round-Robin）顺序返回下一个默认伪装 SNI 域名。
// 针对通配符规则（如 *.windowsupdate.com），自动转换为合法的常见子域名（如 update.windowsupdate.com, download.windowsupdate.com 等）。
func NextDefaultSNIServerName() string {
	if len(DefaultSNIDomains) == 0 {
		return "microsoft.com"
	}
	idx := atomic.AddUint64(&defaultSNIIndex, 1) - 1
	d := DefaultSNIDomains[idx%uint64(len(DefaultSNIDomains))]
	if strings.HasPrefix(d, "*.") {
		subIdx := atomic.AddUint64(&windowsUpdateIndex, 1) - 1
		sub := windowsUpdateSubdomains[subIdx%uint64(len(windowsUpdateSubdomains))]
		return sub + d[1:]
	}
	return d
}

// ConsistentDefaultSNIForHost 基于访问的目标主机名计算稳定的伪装 SNI 域名。
// 针对同一主机名始终返回同一个伪装域名，使 HTTP/2 传输通道与 TCP 连接池能够高效复用，杜绝频繁切换导致连接池膨胀与端口耗尽。
func ConsistentDefaultSNIForHost(host string) string {
	if len(DefaultSNIDomains) == 0 {
		return "microsoft.com"
	}
	clean := netdial.CleanHost(host)
	var h uint64 = 14695981039346656037
	for i := 0; i < len(clean); i++ {
		h ^= uint64(clean[i])
		h *= 1099511628211
	}
	d := DefaultSNIDomains[h%uint64(len(DefaultSNIDomains))]
	if strings.HasPrefix(d, "*.") {
		sub := windowsUpdateSubdomains[(h>>8)%uint64(len(windowsUpdateSubdomains))]
		return sub + d[1:]
	}
	return d
}

type sniServerNameKey struct{}

func WithSNIServerName(ctx context.Context, serverName string) context.Context {
	if strings.TrimSpace(serverName) == "" {
		return ctx
	}
	return context.WithValue(ctx, sniServerNameKey{}, strings.TrimSpace(serverName))
}

// HasCustomSNIServerName 检查当前 Context 中是否显式注入了自定义的伪装 SNI（且非 "none"）。
func HasCustomSNIServerName(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	if v, ok := ctx.Value(sniServerNameKey{}).(string); ok && v != "" {
		return !strings.EqualFold(v, "none")
	}
	return false
}

// SNIServerNameFromContext 从 Context 中获取 SNI 伪装域名。
// 若未显式指定自定义 SNI，则自动从大型服务不受影响的白名单域名中轮换选取一个，绝不留空。
// 若显式指定为 "none"，则明确返回空字符串以发送无 SNI 扩展的握手。
func SNIServerNameFromContext(ctx context.Context) string {
	if ctx != nil {
		if v, ok := ctx.Value(sniServerNameKey{}).(string); ok && v != "" {
			if strings.EqualFold(v, "none") {
				return ""
			}
			return v
		}
	}
	return NextDefaultSNIServerName()
}

type routeEntry struct {
	mode   string
	expiry time.Time
}

type routeFlightCall struct {
	done chan struct{}
}

var (
	routeMu       sync.RWMutex
	routes        = map[string]routeEntry{}
	routeFlightMu sync.Mutex
	routeFlights  = map[string]*routeFlightCall{}
)

func getCachedRoute(host string) (string, bool) {
	routeMu.RLock()
	defer routeMu.RUnlock()
	e, ok := routes[host]
	if !ok || time.Now().After(e.expiry) {
		return "", false
	}
	return e.mode, true
}

func setCachedRoute(host, mode string) {
	routeMu.Lock()
	if len(routes) >= maxRouteEntries {
		now := time.Now()
		for k, v := range routes {
			if now.After(v.expiry) {
				delete(routes, k)
			}
		}
		if len(routes) >= maxRouteEntries {
			for k := range routes {
				delete(routes, k)
				break
			}
		}
	}
	routes[host] = routeEntry{mode: mode, expiry: time.Now().Add(routeCacheTTL)}
	routeMu.Unlock()
}

func clearCachedRoute(host string) {
	routeMu.Lock()
	delete(routes, host)
	routeMu.Unlock()
}

func DetectTransportMode(ctx context.Context, host string) string {
	mode, _ := DetectTransportModeWithStatus(ctx, host, "")
	return mode
}

func DetectTransportModeWithStatus(ctx context.Context, host, ipMode string) (mode string, confident bool) {
	host = netdial.CleanHost(host)
	if cached, ok := getCachedRoute(host); ok {
		return cached, true
	}
	ips, err := ResolveHostIPsByMode(ctx, host, ipMode)
	if err == nil && len(ips) > 0 {
		for _, ipStr := range ips {
			if netdial.IsCloudflareIP(net.ParseIP(ipStr)) {
				return "ech", true
			}
		}
		// 非 Cloudflare 节点：若配置了显式自定义伪装 SNI 则首选 sni，否则首选 fragment（TLS 记录分片绕过 GFW）
		if HasCustomSNIServerName(ctx) {
			return "sni", true
		}
		return "fragment", true
	}
	return "ech", false
}

func resolveEffectiveIPMode(ipMode string) string {
	norm := netdial.NormalizeIPMode(ipMode)
	if norm == "" {
		norm = currentConfig().ipMode
	}
	return netdial.EffectiveIPMode(norm)
}

func extractRequestHost(req *http.Request) string {
	if req == nil {
		return ""
	}
	if req.Host != "" {
		return netdial.CleanHost(req.Host)
	}
	if req.URL != nil {
		return netdial.CleanHost(req.URL.Host)
	}
	return ""
}

const maxBufferedReqBody = 1 << 20 // 1MB

func ensureReplayableBody(req *http.Request) {
	if req == nil || req.Body == nil || req.Body == http.NoBody || req.GetBody != nil {
		return
	}
	if req.ContentLength < 0 || req.ContentLength > maxBufferedReqBody {
		return
	}
	if b, err := io.ReadAll(io.LimitReader(req.Body, maxBufferedReqBody+1)); err == nil && len(b) <= maxBufferedReqBody {
		_ = req.Body.Close()
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(b)), nil
		}
		req.Body = io.NopCloser(bytes.NewReader(b))
	}
}

func rewindRequestBody(req *http.Request) {
	if req != nil && req.GetBody != nil {
		if b, err := req.GetBody(); err == nil {
			req.Body = b
		}
	}
}

// bufferRaceBody 把请求体读入内存，供各竞速分支各取一份完整副本。
//
// 返回 ok=false 表示请求体超过 maxBufferedReqBody 上限、长度未知且超限，或读取出错，
// 调用方必须改走串行路径。绝不能拿被 LimitReader 截断的 body 去竞速：那样每个分支
// 都会发出残缺请求，而 clone.ContentLength 仍是原始值，上游要么报长度不符、要么
// 在 chunked 传输下静默丢失尾部（典型表现是上传大文件后服务端存到半截文件）。
func bufferRaceBody(req *http.Request) ([]byte, bool) {
	if req == nil || req.Body == nil || req.Body == http.NoBody {
		return nil, true
	}
	if req.ContentLength > maxBufferedReqBody {
		return nil, false
	}
	if req.GetBody != nil {
		rc, err := req.GetBody()
		if err != nil {
			return nil, false
		}
		defer rc.Close()
		b, rerr := io.ReadAll(io.LimitReader(rc, maxBufferedReqBody+1))
		if rerr != nil || len(b) > maxBufferedReqBody {
			return nil, false
		}
		return b, true
	}
	b, err := io.ReadAll(io.LimitReader(req.Body, maxBufferedReqBody+1))
	if err != nil {
		// 已读部分接回剩余流，让串行路径能继续读到完整 body。
		req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), req.Body))
		return nil, false
	}
	if len(b) > maxBufferedReqBody {
		// 长度未知（chunked）且超出上限：同样把已读部分接回，保持 body 完整可读。
		req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), req.Body))
		return nil, false
	}
	req.Body = io.NopCloser(bytes.NewReader(b))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(b)), nil
	}
	return b, true
}

func cloneRequestForRace(req *http.Request, ctx context.Context, bodyBytes []byte) *http.Request {
	clone := req.Clone(ctx)
	// 用 != nil 而非 len > 0：空 body 的解是 []byte{}（非 nil），必须走这里重建
	// 独立的 Reader，否则两个分支会共享同一个 Body 指针。
	if bodyBytes != nil {
		clone.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		clone.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytes)), nil
		}
	} else if req.Body == nil || req.Body == http.NoBody {
		clone.Body = http.NoBody
	}
	return clone
}

type raceResult struct {
	mode string
	resp *http.Response
	err  error
}

type bodyCloseNotifier struct {
	io.ReadCloser
	once    sync.Once
	onClose func()
}

func (b *bodyCloseNotifier) Close() error {
	var err error
	if b.ReadCloser != nil {
		err = b.ReadCloser.Close()
	}
	b.once.Do(func() {
		if b.onClose != nil {
			b.onClose()
		}
	})
	return err
}

func raceModes(req *http.Request, modes []string, normIPMode string, host string) (*http.Response, error) {
	if len(modes) == 0 {
		return nil, fmt.Errorf("no transport modes to race for %s", host)
	}
	if len(modes) == 1 {
		rewindRequestBody(req)
		resp, err := doSingleMode(req, modes[0], normIPMode)
		if err == nil {
			setCachedRoute(host, modes[0])
		}
		return resp, err
	}

	bodyBytes, canRace := bufferRaceBody(req)
	if !canRace {
		// 请求体超过缓冲上限（或长度未知且超限、读取出错），无法安全克隆给多个分支。
		// 改为串行尝试——宁慢不残。首次尝试拿到的就是完整 body；只有 GetBody 可重放时
		// 才继续试后续模式，否则第二个分支只会读到已耗尽的流。
		replayable := req.GetBody != nil
		var lastErr error
		for i, m := range modes {
			if i > 0 && !replayable {
				break
			}
			rewindRequestBody(req)
			resp, err := doSingleMode(req, m, normIPMode)
			if err == nil {
				setCachedRoute(host, m)
				return resp, nil
			}
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if IsCertError(err) {
				return nil, err
			}
			if ctxErr := req.Context().Err(); ctxErr != nil {
				return nil, ctxErr
			}
			lastErr = err
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("all transport modes (%s) failed for %s", strings.Join(modes, ", "), host)
	}

	racers := make(map[string]context.CancelFunc, len(modes))
	resCh := make(chan raceResult, len(modes))

	for _, m := range modes {
		mode := m
		ctx, cancel := context.WithCancel(req.Context())
		racers[mode] = cancel
		go func() {
			cloneReq := cloneRequestForRace(req, ctx, bodyBytes)
			resp, err := doSingleMode(cloneReq, mode, normIPMode)
			if err != nil {
				resCh <- raceResult{mode: mode, resp: nil, err: err}
				return
			}
			resCh <- raceResult{mode: mode, resp: resp, err: nil}
		}()
	}

	var lastErr error
	pending := len(modes)

	for pending > 0 {
		select {
		case <-req.Context().Done():
			for _, cancel := range racers {
				cancel()
			}
			return nil, req.Context().Err()
		case res := <-resCh:
			pending--
			if res.err != nil {
				lastErr = res.err
				continue
			}
			// 只要拿到响应就原样透传：取消落后/失败分支的 context，但保留优胜分支的
			// context 直到 Response.Body 被完全读取并 Close，避免在传输流读取期间
			// 因为取消上下文导致流中断（ERR_CONTENT_LENGTH_MISMATCH / 错误返回200）。
			winnerCancel := racers[res.mode]
			delete(racers, res.mode)
			for _, cancel := range racers {
				cancel()
			}
			if winnerCancel != nil && res.resp.Body != nil {
				res.resp.Body = &bodyCloseNotifier{
					ReadCloser: res.resp.Body,
					onClose:    winnerCancel,
				}
			}
			go func(rem int) {
				for i := 0; i < rem; i++ {
					r := <-resCh
					if r.resp != nil && r.resp.Body != nil {
						_ = r.resp.Body.Close()
					}
				}
			}(pending)

			setCachedRoute(host, res.mode)
			return res.resp, nil
		}
	}
	for _, cancel := range racers {
		cancel()
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("all transport modes (%s) failed for %s", strings.Join(modes, ", "), host)
}

// AllTransportModes 是智能路由必须穷尽的全部本地传输通道：
// direct / fragment，以及 4 个互相平行的独立方案 ech-self（目标自带 ECH）/ ech-cf（Cloudflare 隧道）/ sni-none（空 SNI）/ sni-front（默认伪装 SNI）。
var AllTransportModes = []string{"direct", "fragment", "ech-self", "ech-cf", "sni-none", "sni-front"}

// probeModeStages 是 auto 探测的分阶段竞速顺序：同一阶段内全部并行竞速，阶段之间按
// probeStageStagger 阶梯启动。SNI 两通道最先发（不带 0xfe0d），随后 direct / fragment
// 一起竞速，带 ECH（0xfe0d）的 ech-cf / ech-self 单独放到最后阶段，避免其触发的 RST
// 连坐把前面本可成功的通道一起打成全挂（详见 probeAllModes 注释）。
var probeModeStages = [][]string{
	{"sni-front", "sni-none"},
	{"direct", "fragment"},
	{"ech-cf", "ech-self"},
}

// ErrDNSResolveFailed 表示通道在 DoH/DNS 解析阶段即已失败，根本未进入 TCP/TLS 拨号。
// 出现该错误时 ExhaustedAllModes() 必须返回 false，防止未真正尝试传输通道就直接漏入全局代理。
var ErrDNSResolveFailed = errors.New("dns resolve failed")

// AllModesFailedError 表示本次请求已完整尝试完 direct / fragment / sni / ech 全部通道且均失败。
// 仅当返回该错误（且 ExhaustedAllModes() 为 true）时，上层代理才允许回退到全局上游代理（-fallback）。
type AllModesFailedError struct {
	Host      string
	Attempted []string
	Errs      map[string]error
}

func (e *AllModesFailedError) Error() string {
	if e == nil {
		return "all transport modes failed"
	}
	parts := make([]string, 0, len(e.Attempted))
	for _, m := range e.Attempted {
		if err, ok := e.Errs[m]; ok && err != nil {
			parts = append(parts, fmt.Sprintf("%s: %v", m, err))
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("all transport modes failed for %s", e.Host)
	}
	return fmt.Sprintf("all transport modes failed for %s (%s)", e.Host, strings.Join(parts, "; "))
}

// Unwrap 支持 errors.Is / errors.As 遍历各通道原始错误（如 CertError、context.Canceled）。
func (e *AllModesFailedError) Unwrap() []error {
	if e == nil {
		return nil
	}
	out := make([]error, 0, len(e.Attempted))
	for _, m := range e.Attempted {
		if err, ok := e.Errs[m]; ok && err != nil {
			out = append(out, err)
		}
	}
	return out
}

// ExhaustedAllModes 报告是否确实完整尝试了 direct / fragment / sni / ech 全部 4 种通道。
// 若任一通道仅在 DNS/DoH 解析阶段失败（未实际发起传输层拨号），返回 false 阻止误回退全局代理。
func (e *AllModesFailedError) ExhaustedAllModes() bool {
	if e == nil {
		return false
	}
	seen := make(map[string]bool, len(e.Attempted))
	for _, m := range e.Attempted {
		seen[m] = true
	}
	for _, reqMode := range AllTransportModes {
		if !seen[reqMode] {
			return false
		}
		if errors.Is(e.Errs[reqMode], ErrDNSResolveFailed) {
			return false
		}
	}
	return true
}

// IsAllModesFailed 判断错误是否代表「已尝试完 direct/fragment/sni/ech 全部 4 种本地通道且均失败」。
func IsAllModesFailed(err error) bool {
	var allErr *AllModesFailedError
	if !errors.As(err, &allErr) {
		return false
	}
	return allErr.ExhaustedAllModes()
}

var (
	probeStageStagger = 500 * time.Millisecond

	directDoFn   = directDo
	fragmentDoFn = func(req *http.Request, ipMode string) (*http.Response, error) { return FragmentDo(req, ipMode) }
	echSelfDoFn  = func(req *http.Request, ipMode string) (*http.Response, error) { return ECHSelfDo(req, ipMode) }
	echDoFn      = func(req *http.Request, ipMode string) (*http.Response, error) { return Do(req, ipMode) }
	sniNoneDoFn  = func(req *http.Request, ipMode string) (*http.Response, error) { return SNINoneDo(req, ipMode) }
	sniFrontDoFn = func(req *http.Request, ipMode string) (*http.Response, error) { return SNIFrontDo(req, ipMode) }
)

func buildAllModesError(host string, modeErrs map[string]error) *AllModesFailedError {
	attempted := make([]string, 0, len(modeErrs))
	errsCopy := make(map[string]error, len(modeErrs))
	for _, m := range AllTransportModes {
		if err, ok := modeErrs[m]; ok {
			attempted = append(attempted, m)
			errsCopy[m] = err
		}
	}
	for m, err := range modeErrs {
		if _, exists := errsCopy[m]; !exists {
			attempted = append(attempted, m)
			errsCopy[m] = err
		}
	}
	return &AllModesFailedError{
		Host:      host,
		Attempted: attempted,
		Errs:      errsCopy,
	}
}

// probeAllModes 对尚未尝试过的本地通道执行分阶段并发竞速：
//
//	阶段1: sni-front + sni-none（并行竞速，最先启动）
//	阶段2: direct + fragment（并行竞速）
//	阶段3: ech-cf + ech-self（带 ECH 的通道，并行竞速且单独放到最后）
//
// 为什么带 ECH 的通道必须单独放最后：实测当前网络对任何携带 TLS ECH 扩展（0xfe0d）
// 的 ClientHello 会立即回 RST，并在同一目标 IP:port 上存在短暂连坐窗口。若 ech-* 与
// sni-* / direct / fragment 同批并发，ech 发出的 0xfe0d 会把同批本来正常的连接一起
// 打成 RST，导致整批全挂。因此把 SNI 阶段提前先发，direct / fragment 随后竞速，
// 带 ECH 的 ech-cf / ech-self 放最后阶段；前面任一通道成功即返回并取消其余分支。
//   - 只要任一通道成功即写入路由缓存并返回，后续同域名请求直接复用；
//   - 当前阶段全部失败时立即推进下一阶段，不空等阶梯定时器；
//   - 只有全部通道都实际执行并失败时才返回 *AllModesFailedError。
func probeAllModes(req *http.Request, normIPMode, host string, alreadyFailed map[string]error) (*http.Response, error) {
	parentCtx := context.Background()
	if req != nil && req.Context() != nil {
		parentCtx = req.Context()
	}

	modeErrs := make(map[string]error, len(AllTransportModes))
	for m, err := range alreadyFailed {
		modeErrs[m] = err
	}

	var stages [][]string
	totalRemaining := 0
	for _, st := range probeModeStages {
		var filtered []string
		for _, m := range st {
			if _, failed := modeErrs[m]; !failed {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) > 0 {
			stages = append(stages, filtered)
			totalRemaining += len(filtered)
		}
	}
	if totalRemaining == 0 {
		return nil, buildAllModesError(host, modeErrs)
	}

	bodyBytes, canRace := bufferRaceBody(req)
	if !canRace {
		// 请求体不可安全缓冲克隆（>1MB 或未知长度超限）：退化为串行尝试；
		// 仅在能够完整尝试全部模式时才返回 AllModesFailedError，否则返回原始错误阻止误转全局代理。
		replayable := req.GetBody != nil
		var lastErr error
		triedCount := 0
		for _, st := range stages {
			for _, m := range st {
				if triedCount > 0 && !replayable {
					if lastErr != nil {
						return nil, lastErr
					}
					return nil, fmt.Errorf("non-replayable body aborted mode probing for %s", host)
				}
				rewindRequestBody(req)
				resp, err := doSingleMode(req, m, normIPMode)
				triedCount++
				if err == nil && resp != nil {
					setCachedRoute(host, m)
					return resp, nil
				}
				if resp != nil && resp.Body != nil {
					_ = resp.Body.Close()
				}
				if err == nil {
					err = fmt.Errorf("%s returned nil response", m)
				}
				if ctxErr := parentCtx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				modeErrs[m] = err
				lastErr = err
			}
		}
		allErr := buildAllModesError(host, modeErrs)
		if allErr.ExhaustedAllModes() {
			return nil, allErr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("transport mode probing incomplete for %s", host)
	}

	racers := make(map[string]context.CancelFunc, totalRemaining)
	resCh := make(chan raceResult, totalRemaining)
	nextStage := 0
	inFlight := 0

	launchStage := func() {
		if nextStage >= len(stages) {
			return
		}
		for _, mode := range stages[nextStage] {
			ctx, cancel := context.WithCancel(parentCtx)
			racers[mode] = cancel
			cloneReq := cloneRequestForRace(req, ctx, bodyBytes)
			callFn := modeHandler(mode)
			inFlight++
			go func(m string, r *http.Request, fn func(*http.Request, string) (*http.Response, error)) {
				resp, err := fn(r, normIPMode)
				if err == nil && resp == nil {
					err = fmt.Errorf("%s returned nil response", m)
				}
				resCh <- raceResult{mode: m, resp: resp, err: err}
			}(mode, cloneReq, callFn)
		}
		nextStage++
	}

	launchStage()

	var staggerTimer *time.Timer
	var staggerCh <-chan time.Time
	resetStagger := func() {
		if nextStage >= len(stages) {
			if staggerTimer != nil {
				staggerTimer.Stop()
			}
			staggerCh = nil
			return
		}
		d := probeStageStagger
		if d <= 0 {
			d = time.Millisecond
		}
		if staggerTimer == nil {
			staggerTimer = time.NewTimer(d)
		} else {
			if !staggerTimer.Stop() {
				select {
				case <-staggerTimer.C:
				default:
				}
			}
			staggerTimer.Reset(d)
		}
		staggerCh = staggerTimer.C
	}
	resetStagger()
	defer func() {
		if staggerTimer != nil {
			staggerTimer.Stop()
		}
	}()

	for inFlight > 0 || nextStage < len(stages) {
		select {
		case <-parentCtx.Done():
			for _, cancel := range racers {
				cancel()
			}
			if inFlight > 0 {
				go func(rem int) {
					for i := 0; i < rem; i++ {
						r := <-resCh
						if r.resp != nil && r.resp.Body != nil {
							_ = r.resp.Body.Close()
						}
					}
				}(inFlight)
			}
			return nil, parentCtx.Err()

		case <-staggerCh:
			launchStage()
			resetStagger()

		case res := <-resCh:
			inFlight--
			if res.err == nil && res.resp != nil {
				winnerCancel := racers[res.mode]
				delete(racers, res.mode)
				for _, cancel := range racers {
					cancel()
				}
				if winnerCancel != nil {
					if res.resp.Body != nil {
						res.resp.Body = &bodyCloseNotifier{
							ReadCloser: res.resp.Body,
							onClose:    winnerCancel,
						}
					} else {
						winnerCancel()
					}
				}
				if inFlight > 0 {
					go func(rem int) {
						for i := 0; i < rem; i++ {
							r := <-resCh
							if r.resp != nil && r.resp.Body != nil {
								_ = r.resp.Body.Close()
							}
						}
					}(inFlight)
				}
				setCachedRoute(host, res.mode)
				return res.resp, nil
			}
			if res.resp != nil && res.resp.Body != nil {
				_ = res.resp.Body.Close()
			}
			modeErrs[res.mode] = res.err
			// 当前阶段所有分支都已失败：无需空等阶梯定时器，立刻推进下一阶段。
			if inFlight == 0 && nextStage < len(stages) {
				launchStage()
				resetStagger()
			}
		}
	}

	for _, cancel := range racers {
		cancel()
	}
	return nil, buildAllModesError(host, modeErrs)
}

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
