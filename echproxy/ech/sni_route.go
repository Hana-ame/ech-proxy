package cloudflare_ech

import (
	"bytes"
	"context"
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
	pinnedRoutes  = map[string]string{}
	routeFlightMu sync.Mutex
	routeFlights  = map[string]*routeFlightCall{}
)

func getCachedRoute(host string) (string, bool) {
	routeMu.RLock()
	defer routeMu.RUnlock()
	if pinned, ok := pinnedRoutes[strings.ToLower(strings.TrimSpace(host))]; ok && pinned != "" {
		return pinned, true
	}
	e, ok := routes[host]
	if !ok || time.Now().After(e.expiry) {
		return "", false
	}
	return e.mode, true
}

// GetCachedRoute 返回指定域名的当前生效通道（优先返回手动锁定通道，其次返回探测缓存）。
func GetCachedRoute(host string) (string, bool) {
	return getCachedRoute(strings.ToLower(strings.TrimSpace(host)))
}

// ClearCachedRoute 清除单个域名的探测路由缓存。
func ClearCachedRoute(host string) {
	clearCachedRoute(strings.ToLower(strings.TrimSpace(host)))
}

// ClearAllCachedRoutes 清空全部探测路由缓存（例如切换网络或修改 IP 协议族时调用）。
func ClearAllCachedRoutes() {
	routeMu.Lock()
	routes = map[string]routeEntry{}
	routeMu.Unlock()
}

// SetPinnedRoute 为指定域名锁定固定通道（如 "ech-self"、"fragment"、"direct"）；mode 为空时解除锁定。
func SetPinnedRoute(host, mode string) {
	h := strings.ToLower(strings.TrimSpace(host))
	m := strings.ToLower(strings.TrimSpace(mode))
	if h == "" {
		return
	}
	routeMu.Lock()
	if m == "" {
		delete(pinnedRoutes, h)
	} else {
		pinnedRoutes[h] = m
	}
	routeMu.Unlock()
}

// SetPinnedRoutes 批量替换手动锁定通道表。
func SetPinnedRoutes(entries map[string]string) {
	next := make(map[string]string, len(entries))
	for k, v := range entries {
		h := strings.ToLower(strings.TrimSpace(k))
		m := strings.ToLower(strings.TrimSpace(v))
		if h != "" && m != "" {
			next[h] = m
		}
	}
	routeMu.Lock()
	pinnedRoutes = next
	routeMu.Unlock()
}

// ListPinnedRoutes 返回当前手动锁定通道的副本。
func ListPinnedRoutes() map[string]string {
	routeMu.RLock()
	defer routeMu.RUnlock()
	out := make(map[string]string, len(pinnedRoutes))
	for k, v := range pinnedRoutes {
		out[k] = v
	}
	return out
}

// ExportRouteCache 导出未过期的探测路由缓存（用于退出时持久化到磁盘）。
func ExportRouteCache() map[string]string {
	routeMu.RLock()
	defer routeMu.RUnlock()
	now := time.Now()
	out := make(map[string]string, len(routes))
	for k, v := range routes {
		if now.Before(v.expiry) && v.mode != "" {
			out[k] = v.mode
		}
	}
	return out
}

// ImportRouteCache 启动时加载历史探测路由缓存，减少冷启动重复竞速。
func ImportRouteCache(entries map[string]string) {
	if len(entries) == 0 {
		return
	}
	exp := time.Now().Add(routeCacheTTL)
	routeMu.Lock()
	for k, v := range entries {
		h := strings.ToLower(strings.TrimSpace(k))
		m := strings.ToLower(strings.TrimSpace(v))
		if h == "" || m == "" {
			continue
		}
		if len(routes) >= maxRouteEntries {
			break
		}
		routes[h] = routeEntry{mode: m, expiry: exp}
	}
	routeMu.Unlock()
}

// RouteCacheCount 返回当前活跃路由缓存条目数。
func RouteCacheCount() int {
	routeMu.RLock()
	defer routeMu.RUnlock()
	return len(routes)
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
// direct / fragment，以及 5 个互相平行的独立方案 ech-self（目标自带 ECH）/ ech-cf（Cloudflare 隧道）/ quic（HTTP/3 ECH）/ sni-none（空 SNI）/ sni-front（默认伪装 SNI）。
var AllTransportModes = []string{"direct", "fragment", "ech-self", "ech-cf", "quic", "sni-none", "sni-front"}

// probeModeStages 是 auto 探测的分阶段竞速顺序：同一阶段内全部并行竞速，阶段之间按
// probeStageStagger 阶梯启动。SNI 两通道最先发（不带 0xfe0d），随后 direct / fragment
// 一起竞速，带 ECH（0xfe0d）的 ech-cf / ech-self 与 quic 单独放到最后阶段并行竞速，
// 避免其触发的 RST 连坐把前面本可成功的通道一起打成全挂（详见 probeAllModes 注释）。
var probeModeStages = [][]string{
	{"sni-front", "sni-none"},
	{"direct", "fragment"},
	{"ech-cf", "ech-self", "quic"},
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
	quicDoFn     = func(req *http.Request, ipMode string) (*http.Response, error) { return QUICDo(req, ipMode) }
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
//	阶段3: ech-cf + ech-self + quic（带 ECH 的 TCP/QUIC 通道，并行竞速且单独放到最后）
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

