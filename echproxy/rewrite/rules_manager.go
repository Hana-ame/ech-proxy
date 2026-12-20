package rewrite

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
)

type AdScriptOptions struct {
	Enabled            bool
	SkipAdScript       bool
	SkipAdBlock        bool
	AllMode            bool
	ScriptURL          string
	WhitelistURL       string
	AdultSitesURL      string
	BlocklistURL       string
	UpdateInterval     time.Duration
	CacheDir           string
	FetchFn            func(string) ([]byte, error)
	OnWhitelistUpdated func([]string)

	// PACFile 是显式指定的本地 pac.txt 路径（-pac-file / ECH_PROXY_PAC_FILE）。
	PACFile string
	// NoLocalPAC 为 true 时忽略一切本地 pac.txt，直接用在线白名单（-no-local-pac）。
	NoLocalPAC bool
	// BypassURL 是显式指定的 bypass.txt 地址（-bypass-url / ECH_PROXY_BYPASS_URL）。
	BypassURL string
	// BypassFile 是显式指定的本地 bypass.txt 路径（-bypass-file / ECH_PROXY_BYPASS_FILE）。
	BypassFile string
	// NoLocalBypass 为 true 时忽略一切本地 bypass.txt，直接使用在线地址（-no-local-bypass）。
	NoLocalBypass bool
	// OnBypassUpdated 在 bypass.txt 更新后触发（用于热刷新系统 PAC）。
	OnBypassUpdated func([]string)
	// DataDir 是数据目录，用于探测 <dataDir>/pac.txt 与 <dataDir>/bypass.txt；可为空。
	DataDir string
}

type AdScriptManager struct {
	mu           sync.RWMutex
	enabled      atomic.Bool
	skipAdBlock  atomic.Bool
	allMode      atomic.Bool
	scriptURL    string
	whitelistURL string
	// whitelistKind 记录 whitelistURL 的来源类别（explicit / local-pac / remote）。
	whitelistKind string
	// whitelistLocalPath 是命中的本地 pac.txt 绝对路径（非本地来源时为空）。
	whitelistLocalPath string
	bypassURL          string
	bypassKind         string
	bypassLocalPath    string
	adultSitesURL      string
	blocklistURL       string
	updateInterval     time.Duration
	cacheDir           string
	fetchFn            func(string) ([]byte, error)

	onWhitelistUpdated func([]string)
	onBypassUpdated    func([]string)

	whitelistPtr     atomic.Pointer[[]string]
	whitelistHistory [][]string
	bypassPtr        atomic.Pointer[[]string]
	proxyBypassPtr   atomic.Pointer[[]string]
	adultSites       []string

	scriptBytes []byte
	versionHash string
	source      string
	blocklist   BlocklistRules
	lastUpdated time.Time
	lastError   string
	stopOnce    sync.Once
	stopCh      chan struct{}
}

func NewAdScriptManager(opts AdScriptOptions) *AdScriptManager {
	scriptURL := strings.TrimSpace(opts.ScriptURL)
	if scriptURL == "" {
		scriptURL = DefaultAdScriptURL
	}
	// PAC 白名单来源：本地 pac.txt 存在则默认用本地（issue：自定义本地 text 文件），
	// 否则回退到在线 DefaultWhitelistURL。显式 -whitelist-url 永远优先。
	src := ResolveWhitelistSource(WhitelistSourceOptions{
		ExplicitURL:  strings.TrimSpace(opts.WhitelistURL),
		ExplicitPath: strings.TrimSpace(opts.PACFile),
		DataDir:      strings.TrimSpace(opts.DataDir),
		DisableLocal: opts.NoLocalPAC,
	})
	whiteURL := src.URL
	for _, w := range src.Warnings {
		log.Printf("[AdScript] %s", w)
	}
	bypassSrc := ResolveBypassSource(WhitelistSourceOptions{
		ExplicitURL:  strings.TrimSpace(opts.BypassURL),
		ExplicitPath: strings.TrimSpace(opts.BypassFile),
		DataDir:      strings.TrimSpace(opts.DataDir),
		DisableLocal: opts.NoLocalBypass,
	})
	for _, w := range bypassSrc.Warnings {
		log.Printf("[AdScript] bypass: %s", w)
	}
	adultURL := strings.TrimSpace(opts.AdultSitesURL)
	if adultURL == "" {
		adultURL = DefaultAdultSitesURL
	}
	blockURL := strings.TrimSpace(opts.BlocklistURL)
	if blockURL == "" {
		blockURL = DefaultBlocklistURL
	}
	interval := opts.UpdateInterval
	if interval <= 0 {
		interval = DefaultAdScriptUpdateInterval
	}
	fetchFn := opts.FetchFn
	if fetchFn == nil {
		fetchFn = netdial.FetchBytes
	}

	m := &AdScriptManager{
		scriptURL:          scriptURL,
		whitelistURL:       whiteURL,
		whitelistKind:      src.Kind,
		whitelistLocalPath: src.LocalPath,
		bypassURL:          bypassSrc.URL,
		bypassKind:         bypassSrc.Kind,
		bypassLocalPath:    bypassSrc.LocalPath,
		adultSitesURL:      adultURL,
		blocklistURL:       blockURL,
		updateInterval:     interval,
		cacheDir:           strings.TrimSpace(opts.CacheDir),
		fetchFn:            fetchFn,
		stopCh:             make(chan struct{}),
	}
	emptyWL := []string{}
	m.whitelistPtr.Store(&emptyWL)
	defaultBypass := defaultSensitiveBypassNormalized()
	m.bypassPtr.Store(&defaultBypass)
	defaultProxyBypass := defaultForeignSensitiveBypassNormalized()
	m.proxyBypassPtr.Store(&defaultProxyBypass)
	m.enabled.Store(opts.Enabled && !opts.SkipAdScript)
	m.skipAdBlock.Store(opts.SkipAdBlock)
	m.allMode.Store(opts.AllMode)

	m.onWhitelistUpdated = opts.OnWhitelistUpdated
	m.onBypassUpdated = opts.OnBypassUpdated

	if m.cacheDir != "" {
		if cached, err := os.ReadFile(filepath.Join(m.cacheDir, cachedScriptName)); err == nil && isValidAdScript(cached) {
			m.setScriptLocked(cached, "cache")
		}
		// 本地 pac.txt（或显式本地路径）是白名单的唯一权威来源，绝不让本地 cache/pac.txt
		// 里的旧远程缓存覆盖它：否则用户放下的自定义 pac.txt 会被上次联网残留顶掉。
		if src.LocalPath == "" {
			if cachedWL, err := os.ReadFile(filepath.Join(m.cacheDir, cachedWhitelistName)); err == nil {
				if domains, perr := ParseDomainList(cachedWL); perr == nil && len(domains) > 0 {
					m.SwapWhitelist(domains)
				}
			}
		}
		if bypassSrc.LocalPath == "" {
			if cachedBP, err := os.ReadFile(filepath.Join(m.cacheDir, cachedBypassName)); err == nil {
				if domains, perr := ParseDomainList(cachedBP); perr == nil && len(domains) > 0 {
					m.SwapBypassList(domains)
				}
			}
		}
	}
	if src.LocalPath != "" {
		// 本地文件同步读取，保证 /proxy.pac 从第一帧起就是本地清单（不依赖后台刷新时序）。
		if raw, err := os.ReadFile(src.LocalPath); err == nil {
			if domains, perr := ParseDomainList(raw); perr == nil {
				m.SwapWhitelist(domains)
			} else {
				log.Printf("[AdScript] parse local pac.txt %s: %v", src.LocalPath, perr)
			}
		} else {
			log.Printf("[AdScript] read local pac.txt %s: %v", src.LocalPath, err)
		}
	}
	if bypassSrc.LocalPath != "" {
		if raw, err := os.ReadFile(bypassSrc.LocalPath); err == nil {
			if domains, perr := ParseDomainList(raw); perr == nil {
				m.SwapBypassList(domains)
			} else {
				log.Printf("[AdScript] parse local bypass.txt %s: %v", bypassSrc.LocalPath, perr)
			}
		} else {
			log.Printf("[AdScript] read local bypass.txt %s: %v", bypassSrc.LocalPath, err)
		}
	}
	return m
}

func (m *AdScriptManager) SetOnWhitelistUpdated(fn func([]string)) {
	if m != nil {
		m.mu.Lock()
		m.onWhitelistUpdated = fn
		m.mu.Unlock()
	}
}

func (m *AdScriptManager) setScriptLocked(raw []byte, src string) {
	sum := sha256.Sum256(raw)
	m.scriptBytes = append([]byte(nil), raw...)
	m.versionHash = hex.EncodeToString(sum[:8])
	m.source = src
	m.lastUpdated = time.Now()
}

func (m *AdScriptManager) SetScript(raw []byte, source ...string) {
	if m == nil {
		return
	}
	src := "remote"
	if len(source) > 0 && source[0] != "" {
		src = source[0]
	}
	m.mu.Lock()
	m.setScriptLocked(raw, src)
	m.mu.Unlock()
}

func isValidAdScript(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > maxAdScriptBytes {
		return false
	}
	return !isHTMLOrXMLErrorPage(trimmed)
}

func (m *AdScriptManager) Enabled() bool {
	return m != nil && m.enabled.Load()
}

func (m *AdScriptManager) SetEnabled(v bool) {
	if m != nil {
		m.enabled.Store(v)
	}
}

// Stats 返回 AdScript/规则模块的概况指标（白名单域名数、阻止规则域名数、脚本字节大小）。
func (m *AdScriptManager) Stats() (whitelistCount int, blocklistCount int, scriptBytesLen int) {
	if m == nil {
		return 0, 0, 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if ptr := m.whitelistPtr.Load(); ptr != nil {
		whitelistCount = len(*ptr)
	}
	blocklistCount = len(m.blocklist.Domains)
	scriptBytesLen = len(m.scriptBytes)
	return
}

func (m *AdScriptManager) BlocklistURL() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.blocklistURL
}

func (m *AdScriptManager) Blocklist() BlocklistRules {
	if m == nil {
		return BlocklistRules{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return BlocklistRules{
		Domains:     append([]string(nil), m.blocklist.Domains...),
		BlockedURLs: append([]string(nil), m.blocklist.BlockedURLs...),
		Selectors:   append([]string(nil), m.blocklist.Selectors...),
	}
}

func (m *AdScriptManager) SetBlocklist(rules BlocklistRules) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.blocklist = BlocklistRules{
		Domains:     normalizeDomainSlice(rules.Domains),
		BlockedURLs: append([]string(nil), rules.BlockedURLs...),
		Selectors:   append([]string(nil), rules.Selectors...),
	}
	m.mu.Unlock()
}

func (m *AdScriptManager) SkipAdScript() bool {
	return m == nil || !m.Enabled()
}

func (m *AdScriptManager) SetSkipAdScript(skip bool) {
	if m != nil {
		m.SetEnabled(!skip)
	}
}

func (m *AdScriptManager) SkipAdBlock() bool {
	return m != nil && m.skipAdBlock.Load()
}

func (m *AdScriptManager) SetSkipAdBlock(skip bool) {
	if m != nil {
		m.skipAdBlock.Store(skip)
	}
}

func (m *AdScriptManager) AllMode() bool {
	return m != nil && m.allMode.Load()
}

func (m *AdScriptManager) SetAllMode(all bool) {
	if m != nil {
		m.allMode.Store(all)
	}
}

func (m *AdScriptManager) ScriptURL() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.scriptURL
}

func (m *AdScriptManager) WhitelistURL() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.whitelistURL
}

// WhitelistSourceKind 返回 PAC 白名单来源类别：explicit / local-pac / remote。
func (m *AdScriptManager) WhitelistSourceKind() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.whitelistKind
}

// WhitelistLocalPath 返回命中的本地 pac.txt 绝对路径（来源非本地时为空）。
func (m *AdScriptManager) WhitelistLocalPath() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.whitelistLocalPath
}

// WhitelistSourceLabel 返回给横幅 / 诊断 / 前端展示的简短来源描述。
func (m *AdScriptManager) WhitelistSourceLabel() string {
	if m == nil {
		return "disabled"
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	switch m.whitelistKind {
	case WhitelistKindLocal:
		if m.whitelistLocalPath != "" {
			return "local pac.txt (" + m.whitelistLocalPath + ")"
		}
		return "local pac.txt"
	case WhitelistKindExplicit:
		if m.whitelistLocalPath != "" {
			return "explicit pac.txt (" + m.whitelistLocalPath + ")"
		}
		return "explicit (" + m.whitelistURL + ")"
	default:
		return m.whitelistURL
	}
}

func (m *AdScriptManager) Whitelist() []string {
	if m == nil {
		return []string{}
	}
	ptr := m.whitelistPtr.Load()
	if ptr == nil || len(*ptr) == 0 {
		return []string{}
	}
	return append([]string(nil), (*ptr)...)
}

// SwapWhitelist 原子替换 PAC 白名单，并将旧值压入历史栈后返回旧值。
func (m *AdScriptManager) SwapWhitelist(domains []string) []string {
	if m == nil {
		return []string{}
	}
	norm := normalizeDomainSlice(domains)
	m.mu.Lock()
	oldPtr := m.whitelistPtr.Swap(&norm)
	var old []string
	if oldPtr != nil {
		old = append([]string(nil), (*oldPtr)...)
	}
	if len(m.whitelistHistory) >= maxWhitelistHistory {
		m.whitelistHistory = append([][]string(nil), m.whitelistHistory[len(m.whitelistHistory)-maxWhitelistHistory+1:]...)
	}
	m.whitelistHistory = append(m.whitelistHistory, old)
	m.mu.Unlock()
	return old
}

func (m *AdScriptManager) SetWhitelist(domains []string) {
	_ = m.SwapWhitelist(domains)
}

// PopWhitelist 弹出（pop）上一次的 PAC 白名单旧值并原子恢复。
func (m *AdScriptManager) PopWhitelist() ([]string, bool) {
	if m == nil {
		return []string{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.whitelistHistory) == 0 {
		return []string{}, false
	}
	idx := len(m.whitelistHistory) - 1
	old := m.whitelistHistory[idx]
	m.whitelistHistory = m.whitelistHistory[:idx]
	restored := append([]string(nil), old...)
	m.whitelistPtr.Store(&restored)
	return append([]string(nil), restored...), true
}

func (m *AdScriptManager) IsWhitelisted(hosts ...string) bool {
	if m == nil {
		return false
	}
	wl := m.Whitelist()
	for _, h := range hosts {
		if MatchDomainInList(h, wl) {
			return true
		}
	}
	return false
}

