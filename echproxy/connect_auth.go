package echproxy

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultPerPeerMaxTunnels = 512
	DefaultGlobalMaxTunnels  = 2048
	DefaultTunnelIdleTimeout = 60 * time.Second
	authFailureWindow        = 5 * time.Minute
	maxAuthFailures          = 10
	// authFailuresPurgeThreshold 是 failures map 的清扫触发阈值：达到该条目数时
	// 顺带删除所有已过窗口的条目，防止来自大量一次性来源 IP 的失败记录无界堆积。
	authFailuresPurgeThreshold = 4096

	ConnectModeAuto   = "auto"
	ConnectModeMITM   = "mitm"
	ConnectModeTunnel = "tunnel"
	ConnectModeNoMITM = "nomitm"
)

type AuthConfig struct {
	Token    string
	Username string
	Password string

	mu       sync.Mutex
	failures map[string]*authFailWindow
}

type authFailWindow struct {
	count     int
	windowEnd time.Time
}

func AuthConfigFromEnv() *AuthConfig {
	return &AuthConfig{
		Token:    strings.TrimSpace(os.Getenv("ECH_PROXY_TOKEN")),
		Username: strings.TrimSpace(os.Getenv("ECH_PROXY_USER")),
		Password: strings.TrimSpace(os.Getenv("ECH_PROXY_PASS")),
	}
}

func (a *AuthConfig) Enabled() bool {
	return a != nil && (a.Token != "" || a.Username != "" || a.Password != "")
}

var ErrAuthRateLimited = errors.New("too many failed authentication attempts")

func (a *AuthConfig) Check(req *http.Request, clientIP string) (bool, error) {
	if !a.Enabled() {
		return true, nil
	}
	now := time.Now()
	a.mu.Lock()
	if a.failures == nil {
		a.failures = make(map[string]*authFailWindow)
	}
	// 过期条目只在「同一 IP 再次失败/成功」时才被覆盖或删除，攻击来源 IP 一旦不再出现
	// 就永久滞留。这里在 map 达到阈值时顺带清扫所有已过窗口的条目，避免无界增长（issue #45）。
	if len(a.failures) >= authFailuresPurgeThreshold {
		for k, v := range a.failures {
			if !now.Before(v.windowEnd) {
				delete(a.failures, k)
			}
		}
		// 清扫后仍然超限，说明 5 分钟窗口内确实有上万个不同来源在打。
		// 此时必须主动淘汰，否则每次请求都要持锁全表扫描一遍 O(N)。
		for k := range a.failures {
			if len(a.failures) < authFailuresPurgeThreshold {
				break
			}
			delete(a.failures, k)
		}
	}
	fw, exists := a.failures[clientIP]
	if exists && now.Before(fw.windowEnd) && fw.count >= maxAuthFailures {
		a.mu.Unlock()
		return false, ErrAuthRateLimited
	}
	a.mu.Unlock()

	ok := a.verifyCredentials(req.Header.Get("Proxy-Authorization")) ||
		a.verifyCredentials(req.Header.Get("Authorization"))

	a.mu.Lock()
	defer a.mu.Unlock()
	if ok {
		delete(a.failures, clientIP)
		return true, nil
	}
	// 重新加锁后必须重新读取 fw/exists，不能沿用上面快照：
	// 凭据校验是在锁外做的，这段时间里并发的失败请求可能已经创建/递增了窗口。
	// 沿用旧快照会让 N 个并发失败只记 1 次（后写者用 {count:1} 覆盖前者的递增），
	// 限速形同虚设。
	fw, exists = a.failures[clientIP]
	if !exists || !now.Before(fw.windowEnd) {
		a.failures[clientIP] = &authFailWindow{count: 1, windowEnd: now.Add(authFailureWindow)}
	} else {
		fw.count++
	}
	return false, nil
}

func (a *AuthConfig) verifyCredentials(headerVal string) bool {
	headerVal = strings.TrimSpace(headerVal)
	if headerVal == "" {
		return false
	}
	if a.Token != "" {
		if strings.HasPrefix(strings.ToLower(headerVal), "bearer ") {
			tok := strings.TrimSpace(headerVal[7:])
			if subtle.ConstantTimeCompare([]byte(tok), []byte(a.Token)) == 1 {
				return true
			}
		}
		if subtle.ConstantTimeCompare([]byte(headerVal), []byte(a.Token)) == 1 {
			return true
		}
	}
	if a.Username != "" || a.Password != "" {
		if strings.HasPrefix(strings.ToLower(headerVal), "basic ") {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(headerVal[6:])); err == nil {
				if parts := strings.SplitN(string(raw), ":", 2); len(parts) == 2 {
					uOK := subtle.ConstantTimeCompare([]byte(parts[0]), []byte(a.Username)) == 1
					pOK := subtle.ConstantTimeCompare([]byte(parts[1]), []byte(a.Password)) == 1
					if uOK && pOK {
						return true
					}
				}
			}
		}
	}
	return false
}

type TunnelLimiter struct {
	PerPeerMax int
	GlobalMax  int
	globalCur  atomic.Int32
	// peerMu 保护 peers。
	//
	// 这里不能用 sync.Map：Acquire 需要「读当前值 → 校验 → 回写」三步原子完成，
	// 而 sync.Map 只保证单步原子。原实现的 LoadOrStore 与 Add(1) 之间存在窗口：
	// G1 释放最后一个隧道把计数减到 0 并 CompareAndDelete 掉该指针，G2 却已在
	// LoadOrStore 拿到同一个指针，随后在孤儿计数器上 Add(1) 成功——这次占用既不计入
	// PerPeerMax（G3 会新建计数器），也永远不会被删除，高并发下可突破单 IP 上限并泄漏 map。
	peerMu sync.Mutex
	peers  map[string]int
}

func NewTunnelLimiter(perPeerMax, globalMax int) *TunnelLimiter {
	if perPeerMax <= 0 {
		perPeerMax = DefaultPerPeerMaxTunnels
	}
	if globalMax <= 0 {
		globalMax = DefaultGlobalMaxTunnels
	}
	return &TunnelLimiter{PerPeerMax: perPeerMax, GlobalMax: globalMax, peers: make(map[string]int)}
}

func (l *TunnelLimiter) Acquire(peerIP string) (func(), bool) {
	if l == nil {
		return func() {}, true
	}
	l.peerMu.Lock()
	if l.peers == nil {
		l.peers = make(map[string]int)
	}
	cur := l.peers[peerIP]
	if cur+1 > l.PerPeerMax {
		l.peerMu.Unlock()
		return nil, false
	}
	if int(l.globalCur.Load())+1 > l.GlobalMax {
		l.peerMu.Unlock()
		return nil, false
	}
	// 递增与校验在同一把锁内完成，不存在「校验通过后被别人改掉」的窗口。
	l.peers[peerIP] = cur + 1
	l.globalCur.Add(1)
	l.peerMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.peerMu.Lock()
			switch n := l.peers[peerIP] - 1; {
			case n <= 0:
				// 归零即删：否则每个出现过的客户端 IP 都会永久残留 map 条目。
				delete(l.peers, peerIP)
			default:
				l.peers[peerIP] = n
			}
			// 全局计数也在锁内递减，保证 globalCur 与 peers 的总和始终一致。
			l.globalCur.Add(-1)
			l.peerMu.Unlock()
		})
	}, true
}

// peerCount 返回某个 peer 当前的活跃隧道数（供测试与诊断使用）。
func (l *TunnelLimiter) peerCount(peerIP string) int {
	if l == nil {
		return 0
	}
	l.peerMu.Lock()
	defer l.peerMu.Unlock()
	return l.peers[peerIP]
}

func (l *TunnelLimiter) ActiveCount() int {
	if l == nil {
		return 0
	}
	return int(l.globalCur.Load())
}

func (l *TunnelLimiter) Stats() (active int, perPeerMax int, globalMax int) {
	if l == nil {
		return 0, 0, 0
	}
	return int(l.globalCur.Load()), l.PerPeerMax, l.GlobalMax
}

// CheckCredentials 校验 SOCKS5 RFC 1929 用户名/密码（也支持将 Token 作为密码或用户名传入）。
func (a *AuthConfig) CheckCredentials(username, password string) bool {
	if !a.Enabled() {
		return true
	}
	if a.Username != "" || a.Password != "" {
		uOK := subtle.ConstantTimeCompare([]byte(username), []byte(a.Username)) == 1
		pOK := subtle.ConstantTimeCompare([]byte(password), []byte(a.Password)) == 1
		if uOK && pOK {
			return true
		}
	}
	if a.Token != "" {
		if subtle.ConstantTimeCompare([]byte(password), []byte(a.Token)) == 1 ||
			subtle.ConstantTimeCompare([]byte(username), []byte(a.Token)) == 1 {
			return true
		}
	}
	return false
}
