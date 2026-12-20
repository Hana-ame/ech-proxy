package rewrite

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (m *AdScriptManager) SetOnBypassUpdated(fn func([]string)) {
	if m != nil {
		m.mu.Lock()
		m.onBypassUpdated = fn
		m.mu.Unlock()
	}
}

func (m *AdScriptManager) BypassURL() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bypassURL
}

func (m *AdScriptManager) BypassSourceKind() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bypassKind
}

func (m *AdScriptManager) BypassLocalPath() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bypassLocalPath
}

func (m *AdScriptManager) bypassSliceReadOnly() []string {
	if m == nil {
		return defaultSensitiveBypassNormalized()
	}
	ptr := m.bypassPtr.Load()
	if ptr == nil || len(*ptr) == 0 {
		return defaultSensitiveBypassNormalized()
	}
	return *ptr
}

func (m *AdScriptManager) proxyBypassSliceReadOnly() []string {
	if m == nil {
		return defaultForeignSensitiveBypassNormalized()
	}
	ptr := m.proxyBypassPtr.Load()
	if ptr == nil || len(*ptr) == 0 {
		return defaultForeignSensitiveBypassNormalized()
	}
	return *ptr
}

func (m *AdScriptManager) BypassList() []string {
	src := m.bypassSliceReadOnly()
	return append([]string(nil), src...)
}

// ProxyBypassList 返回应转交上游全局代理（FALLBACK_STR）的绕过域名列表（不含国内网银/系统更新/OCSP 等直连绕过域）。
func (m *AdScriptManager) ProxyBypassList() []string {
	src := m.proxyBypassSliceReadOnly()
	return append([]string(nil), src...)
}

// DirectBypassList 返回应直接 DIRECT 绕过（绝不走上游全局代理）的域名列表。
func (m *AdScriptManager) DirectBypassList() []string {
	return DefaultDirectBypassDomains()
}

// IsDirectBypassed 判断域名是否命中直连绕过清单（国内网银/支付、系统更新、OCSP/CRL）。
func (m *AdScriptManager) IsDirectBypassed(hosts ...string) bool {
	if m == nil {
		return false
	}
	direct := defaultDirectBypassNormalized()
	for _, h := range hosts {
		if MatchDomainInList(h, direct) {
			return true
		}
	}
	return false
}

// swapBypassListBoth 与 SwapBypassList 相同，但同时返回「已合并内置敏感域」的新表。
//
// 调用方需要「同形态」比较：SwapBypassList 返回的旧表是合并后的，而传入的 domains
// 是文件原文，二者直接对比永远不相等（内置项恒非空）。
func (m *AdScriptManager) swapBypassListBoth(domains []string) (prev, cur []string) {
	if m == nil {
		return []string{}, []string{}
	}
	var norm, proxyNorm []string
	if len(domains) == 0 {
		norm = defaultSensitiveBypassNormalized()
		proxyNorm = defaultForeignSensitiveBypassNormalized()
	} else {
		norm = MergeWithDefaultSensitiveBypass(domains)
		proxyNorm = MergeWithForeignSensitiveBypass(domains)
	}
	m.proxyBypassPtr.Store(&proxyNorm)
	oldPtr := m.bypassPtr.Swap(&norm)
	if oldPtr == nil {
		return []string{}, norm
	}
	return append([]string(nil), (*oldPtr)...), norm
}

func (m *AdScriptManager) SwapBypassList(domains []string) []string {
	prev, _ := m.swapBypassListBoth(domains)
	return prev
}

func (m *AdScriptManager) SetBypassList(domains []string) {
	_ = m.SwapBypassList(domains)
}

func (m *AdScriptManager) IsBypassed(hosts ...string) bool {
	if m == nil {
		return false
	}
	bp := m.bypassSliceReadOnly()
	for _, h := range hosts {
		if MatchDomainInList(h, bp) {
			return true
		}
	}
	return false
}

func (m *AdScriptManager) RefreshBypassOnce() ([]string, error) {
	if m == nil {
		return []string{}, nil
	}
	m.mu.RLock()
	url, fetch, cacheDir, kind, localPath := m.bypassURL, m.fetchFn, m.cacheDir, m.bypassKind, m.bypassLocalPath
	m.mu.RUnlock()

	if url == "" || fetch == nil {
		return m.BypassList(), nil
	}
	var raw []byte
	var err error
	if p, ok := localWhitelistPath(url); ok {
		if localPath != "" {
			p = localPath
		}
		raw, err = os.ReadFile(p)
	} else {
		raw, err = fetch(url)
	}
	if err != nil {
		// 在线默认 bypass.txt 若远端暂未部署或拉取失败，静默保留旧值/空表，不干扰主线 PAC。
		if kind != WhitelistKindRemote {
			log.Printf("[AdScript] Failed to fetch bypass list from %s: %v (retaining previous bypass list)", url, err)
		}
		return m.BypassList(), fmt.Errorf("fetch bypass list from %s: %w", url, err)
	}
	domains, perr := ParseDomainList(raw)
	if perr != nil {
		if kind != WhitelistKindRemote {
			log.Printf("[AdScript] Failed to parse bypass list from %s: %v (retaining previous bypass list)", url, perr)
		}
		return m.BypassList(), fmt.Errorf("parse bypass list from %s: %w", url, perr)
	}
	prev, cur := m.swapBypassListBoth(domains)
	if cacheDir != "" && len(raw) > 0 && kind != WhitelistKindLocal {
		_ = os.MkdirAll(cacheDir, 0o755)
		_ = os.WriteFile(filepath.Join(cacheDir, cachedBypassName), raw, 0o644)
	}
	m.mu.RLock()
	cb := m.onBypassUpdated
	m.mu.RUnlock()
	// 必须和「合并内置敏感域后的新表」比较，不能拿文件原文比：旧表永远是合并过的，
	// 本地 bypass.txt 存在时两者恒不相等，回调会每 30 秒触发一次（重建 PAC + 热刷新系统代理）。
	if cb != nil && !slicesEqual(prev, cur) {
		cb(domains)
	}
	return append([]string(nil), domains...), nil
}

// AdultSitesURL 返回成人网站清单（adult.txt）地址。
func (m *AdScriptManager) AdultSitesURL() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.adultSitesURL
}

// AdultSites 返回当前成人网站清单副本。
func (m *AdScriptManager) AdultSites() []string {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string(nil), m.adultSites...)
}

// SetAdultSites 原子替换成人网站清单（远程刷新与测试用）。
func (m *AdScriptManager) SetAdultSites(list []string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.adultSites = normalizeDomainSlice(list)
	m.mu.Unlock()
}

// SwapAdultSites 原子替换成人网站清单并返回旧清单（回滚/测试用）。
func (m *AdScriptManager) SwapAdultSites(list []string) []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	old := append([]string(nil), m.adultSites...)
	m.adultSites = normalizeDomainSlice(list)
	m.mu.Unlock()
	return old
}

// IsAdultSite 判定 host（或其父域）是否在成人网站清单（adult.txt）中 —— 去广告注入的唯一闸门。
func (m *AdScriptManager) IsAdultSite(hosts ...string) bool {
	if m == nil {
		return false
	}
	adult := m.AdultSites()
	for _, h := range hosts {
		if MatchDomainInList(h, adult) {
			return true
		}
	}
	return false
}

// RefreshAdultSitesOnce 拉取成人网站清单（adult.txt）；解析失败或拉取失败时**保留上一版**，
// 避免瞬时网络故障导致去广告整体失效（与 pac.txt 的严格 fallback=[] 不同：这里宁可沿用旧清单）。
func (m *AdScriptManager) RefreshAdultSitesOnce() ([]string, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.RLock()
	url, fetch := m.adultSitesURL, m.fetchFn
	m.mu.RUnlock()
	if url == "" || fetch == nil {
		return m.AdultSites(), nil
	}
	raw, err := fetch(url)
	if err != nil {
		return m.AdultSites(), fmt.Errorf("fetch adult sites from %s: %w", url, err)
	}
	domains, perr := ParseDomainList(raw)
	if perr != nil {
		return m.AdultSites(), fmt.Errorf("parse adult sites from %s: %w", url, perr)
	}
	m.SetAdultSites(domains)
	return domains, nil
}

// ContainsAdultAd 检测 HTML 中是否真正出现了成人广告内容（内置成人广告特征或 block.json 规则）。
func (m *AdScriptManager) ContainsAdultAd(htmlBody []byte) bool {
	if ContainsAdultAdInHTML(htmlBody) {
		return true
	}
	if m == nil || len(htmlBody) == 0 {
		return false
	}
	bl := m.Blocklist()
	if len(bl.Domains) == 0 && len(bl.Selectors) == 0 {
		return false
	}
	lower := bytes.ToLower(htmlBody)
	for _, d := range bl.Domains {
		if d != "" && bytes.Contains(lower, []byte(strings.ToLower(d))) {
			return true
		}
	}
	for _, sel := range bl.Selectors {
		s := strings.ToLower(strings.TrimSpace(sel))
		if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "#") {
			token := s[1:]
			if token != "" && bytes.Contains(lower, []byte(token)) {
				return true
			}
		} else if s != "" && bytes.Contains(lower, []byte(s)) {
			return true
		}
	}
	return false
}

// IsAdultWebsite 严格仅在页面中真正检测到成人广告内容时才判定为需要替换广告的站点。
func (m *AdScriptManager) IsAdultWebsite(htmlBody []byte, _ ...string) (bool, string) {
	if m.ContainsAdultAd(htmlBody) {
		return true, "html-adult-ad"
	}
	return false, ""
}

func (m *AdScriptManager) VersionHash() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.versionHash
}

func (m *AdScriptManager) Source() string {
	if m == nil {
		return "disabled"
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.source
}

func (m *AdScriptManager) LastUpdated() time.Time {
	if m == nil {
		return time.Time{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastUpdated
}

func (m *AdScriptManager) ScriptBytes() []byte {
	if m == nil || !m.Enabled() {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]byte(nil), m.scriptBytes...)
}

func (m *AdScriptManager) RefreshWhitelistOnce() ([]string, error) {
	if m == nil {
		return []string{}, nil
	}
	m.mu.RLock()
	url, fetch, cacheDir, kind, localPath := m.whitelistURL, m.fetchFn, m.cacheDir, m.whitelistKind, m.whitelistLocalPath
	m.mu.RUnlock()

	if url == "" || fetch == nil {
		return m.Whitelist(), nil
	}
	var raw []byte
	var err error
	if p, ok := localWhitelistPath(url); ok {
		// 本地 pac.txt 是磁盘文件，必须直接读盘：FetchBytes/FetchFn 是远端拉取器
		// （自定义 FetchFn 甚至只认 http），经它们读本地文件会误报拉取失败。
		if localPath != "" {
			p = localPath
		}
		raw, err = os.ReadFile(p)
	} else {
		raw, err = fetch(url)
	}
	if err != nil {
		log.Printf("[AdScript] Failed to fetch pac whitelist from %s: %v (retaining previous whitelist)", url, err)
		return m.Whitelist(), fmt.Errorf("fetch pac whitelist from %s: %w", url, err)
	}
	domains, perr := ParseDomainList(raw)
	if perr != nil {
		log.Printf("[AdScript] Failed to parse pac whitelist from %s: %v (retaining previous whitelist)", url, perr)
		return m.Whitelist(), fmt.Errorf("parse pac whitelist from %s: %w", url, perr)
	}
	prev := m.SwapWhitelist(domains)
	// 本地 pac.txt 本身就是权威文件，绝不把它回写到 cache/pac.txt（否则缓存会与用户文件互相顶）。
	if cacheDir != "" && len(raw) > 0 && kind != WhitelistKindLocal {
		_ = os.MkdirAll(cacheDir, 0o755)
		_ = os.WriteFile(filepath.Join(cacheDir, cachedWhitelistName), raw, 0o644)
	}
	m.mu.RLock()
	cb := m.onWhitelistUpdated
	m.mu.RUnlock()
	if cb != nil && (len(prev) == 0 || !slicesEqual(prev, domains)) {
		cb(domains)
	}
	return append([]string(nil), domains...), nil
}

// refreshInterval 返回后台白名单刷新周期：本地 pac.txt 允许用户随时编辑，
// 用更短的周期做热加载（30s）；在线来源仍按默认 30 分钟。
func (m *AdScriptManager) refreshInterval() time.Duration {
	if m == nil {
		return DefaultAdScriptUpdateInterval
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.whitelistKind == WhitelistKindLocal || m.bypassKind == WhitelistKindLocal {
		const localReloadInterval = 30 * time.Second
		if m.updateInterval < localReloadInterval {
			return m.updateInterval
		}
		return localReloadInterval
	}
	return m.updateInterval
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RefreshBlocklistOnce 拉取远程 block.json（完全与 certs/ 解耦，失败回退至内存内置规则）。
func (m *AdScriptManager) RefreshBlocklistOnce() (BlocklistRules, error) {
	if m == nil {
		return BlocklistRules{}, nil
	}
	m.mu.RLock()
	url, fetch := m.blocklistURL, m.fetchFn
	m.mu.RUnlock()

	if url == "" || fetch == nil {
		m.SetBlocklist(BlocklistRules{})
		return BlocklistRules{}, nil
	}
	raw, err := fetch(url)
	if err != nil {
		m.SetBlocklist(BlocklistRules{})
		return BlocklistRules{}, fmt.Errorf("fetch blocklist from %s: %w", url, err)
	}
	rules, perr := ParseBlocklist(raw)
	if perr != nil {
		m.SetBlocklist(BlocklistRules{})
		return BlocklistRules{}, fmt.Errorf("parse blocklist from %s: %w", url, perr)
	}
	m.SetBlocklist(rules)
	return rules, nil
}

func (m *AdScriptManager) RefreshOnce() (bool, error) {
	if m == nil {
		return false, nil
	}
	// 只刷新 PAC 路由真正需要的 pac.txt 白名单。
	//
	// 不再在这里顺带拉取 adult.txt：网页广告拦截/注入已停用（InjectIntoHTMLForHost
	// 一律原样返回），保留后台每 30 分钟一次 adult.txt 网络请求纯属无意义开销与
	// 隐私泄露面（issue #46）。需要手动刷新仍可显式调用 RefreshAdultSitesOnce。
	_, whiteErr := m.RefreshWhitelistOnce()
	_, _ = m.RefreshBypassOnce()
	return false, whiteErr
}

// updateIntervalValue 返回远程来源的刷新周期（默认 30 分钟）。
func (m *AdScriptManager) updateIntervalValue() time.Duration {
	if m == nil {
		return DefaultAdScriptUpdateInterval
	}
	m.mu.RLock()
	iv := m.updateInterval
	m.mu.RUnlock()
	if iv <= 0 {
		return DefaultAdScriptUpdateInterval
	}
	return iv
}

// refreshLocalSources 只重读本地文件来源，绝不发起任何网络请求。
func (m *AdScriptManager) refreshLocalSources() {
	if m == nil {
		return
	}
	if m.WhitelistSourceKind() == WhitelistKindLocal {
		_, _ = m.RefreshWhitelistOnce()
	}
	if m.BypassSourceKind() == WhitelistKindLocal {
		_, _ = m.RefreshBypassOnce()
	}
}

// refreshRemoteSources 只拉取远程来源，不重复读本地文件。
func (m *AdScriptManager) refreshRemoteSources() {
	if m == nil {
		return
	}
	if k := m.WhitelistSourceKind(); k != "" && k != WhitelistKindLocal {
		_, _ = m.RefreshWhitelistOnce()
	}
	if k := m.BypassSourceKind(); k != "" && k != WhitelistKindLocal {
		_, _ = m.RefreshBypassOnce()
	}
}

func (m *AdScriptManager) StartAutoUpdate(ctx context.Context) {
	if m == nil {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		_, _ = m.RefreshOnce()
		// 两种周期必须分开调度：本地文件来源（pac.txt / bypass.txt）用短周期热加载，
		// 用户改文件即生效；远程来源仍用 updateInterval（默认 30 分钟）。
		//
		// 早期实现用单一 ticker + refreshInterval()，而后者只要「任一来源是本地」就返回 30s，
		// 于是远程 bypass.txt 被以 30 秒一次的频率反复拉取——无意义网络请求、上游服务器压力
		// 与额外的隐私暴露面。
		fast := time.NewTicker(m.refreshInterval())
		defer fast.Stop()
		slow := time.NewTicker(m.updateIntervalValue())
		defer slow.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.stopCh:
				return
			case <-fast.C:
				m.refreshLocalSources()
			case <-slow.C:
				m.refreshRemoteSources()
			}
		}
	}()
}

func (m *AdScriptManager) Stop() {
	if m != nil {
		m.stopOnce.Do(func() { close(m.stopCh) })
	}
}

func (m *AdScriptManager) EffectiveBlockedURLs() []string {
	out := append([]string(nil), DefaultAdNetworkBlockedURLs...)
	if m == nil {
		return out
	}
	bl := m.Blocklist()
	seen := make(map[string]bool, len(out))
	for _, u := range out {
		seen[u] = true
	}
	for _, u := range bl.BlockedURLs {
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

func (m *AdScriptManager) EffectiveAdBlockStyle() string {
	if m == nil {
		return defaultOriginalAdBlockStyle
	}
	bl := m.Blocklist()
	if len(bl.Selectors) == 0 {
		return defaultOriginalAdBlockStyle
	}
	allSels := append([]string(nil), DefaultAdBlockSelectors...)
	seen := make(map[string]bool, len(allSels))
	for _, s := range allSels {
		seen[s] = true
	}
	for _, s := range bl.Selectors {
		if s != "" && !seen[s] {
			seen[s] = true
			allSels = append(allSels, s)
		}
	}
	return `<style id="ech-proxy-adblock-style">` + strings.Join(allSels, ",") + `{display:none!important;visibility:hidden!important;height:0!important;max-height:0!important;overflow:hidden!important;pointer-events:none!important;}</style>`
}

func (m *AdScriptManager) InjectIntoHTML(htmlBody []byte) []byte {
	return m.InjectIntoHTMLForHost(htmlBody)
}

// InjectIntoHTMLForHost 不再修改页面、不再拦截广告、不再插入广告，一律原样返回。
func (m *AdScriptManager) InjectIntoHTMLForHost(htmlBody []byte, hosts ...string) []byte {
	return htmlBody
}

func boolBit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func looksLikeHTMLDocument(b []byte) bool {
	if len(b) > 4096 {
		b = b[:4096]
	}
	lower := bytes.ToLower(b)
	return bytes.Contains(lower, []byte("<html")) ||
		bytes.Contains(lower, []byte("<!doctype html")) ||
		bytes.Contains(lower, []byte("<head")) ||
		bytes.Contains(lower, []byte("<body"))
}
