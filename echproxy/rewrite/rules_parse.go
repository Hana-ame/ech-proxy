package rewrite

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"strings"
	"time"
)

const (
	// DefaultAdScriptURL 是 PAC 方案专属的远程广告脚本（ads.js）默认地址。
	DefaultAdScriptURL = "https://" + netdial.DefaultSiteHost + "/ads.js"

	// DefaultWhitelistURL 是 PAC 方案专属的远程白名单（pac.txt，一行一个 domain）默认地址（失败 fallback = []）。
	DefaultWhitelistURL = "https://" + netdial.DefaultSiteHost + "/pac.txt"

	// DefaultBypassURL 是共存分流用的远程绕过清单（bypass.txt，一行一个 domain）默认地址。
	// 命中 bypass.txt 的域名将跳过 ech-proxy，直接走上游全局代理（-fallback）或直连。
	DefaultBypassURL = "https://" + netdial.DefaultSiteHost + "/bypass.txt"

	// DefaultAdultSitesURL 是「成人网站清单」（adult.txt，一行一个 domain）默认地址 ——
	// 与 pac.txt 并列的第二个文件：pac.txt 只决定 PAC 路由，adult.txt 决定是否去广告 + 插入自有广告。
	// 采用手动维护，不再依赖 HTML 自动检测。
	DefaultAdultSitesURL = "https://" + netdial.DefaultSiteHost + "/adult.txt"

	// DefaultBlocklistURL 是 PAC 方案专属的远程广告屏蔽规则（block.json）默认地址：
	//   - 兼容 JSON 数组/对象、EasyList ||domain^、##selector、HOSTS 格式；
	//   - 与 certs/ 路径完全解耦（certs/ 完全只与 8443 方案相关），拉取失败使用内存内置规则兜底。
	DefaultBlocklistURL = "https://" + netdial.DefaultSiteHost + "/block.json"

	// DefaultAdScriptUpdateInterval 是远程配置后台自动检查更新周期（30 分钟）。
	DefaultAdScriptUpdateInterval = 30 * time.Minute

	maxAdScriptBytes    = 2 << 20
	maxDomainJSONBytes  = 1 << 20
	maxWhitelistHistory = 16
	cachedScriptName    = "ads.js"
	cachedWhitelistName = "pac.txt"
	cachedBypassName    = "bypass.txt"
)

var DefaultAdNetworkBlockedURLs = []string{
	"https://syndication.exoclick.com",
	"https://main.exoclick.com",
	"https://a.magsrv.com",
	"https://a.realsrv.com",
	"https://adserver.juicyads.com",
	"https://poweredby.jads.co",
	"https://ads.trafficjunky.net",
	"https://ads.ero-advertising.com",
	"https://cdn.tsyndicate.com",
	"https://pagead2.googlesyndication.com",
	"https://securepubads.g.doubleclick.net",
}

var DefaultAdultAdSignatures = []string{
	"exoclick.com", "exosrv.com", "magsrv.com", "realsrv.com",
	"juicyads.com", "jads.co", "trafficjunky.net", "trafficjunky.com",
	"ero-advertising.com", "ero-advertising.ch", "tsyndicate.com",
	"trafficstars.com", "plugrush.com", "adxpansion.com",
	"media.dlsite.com", "dmm.co.jp/ad", "ad.duga.jp",
	"chaturbate.com/affiliates", "stripchat.com/checkurl",
	"data-exo-zone", "exo-native-widget", "data-juicyads", "adsbyjuicy",
	"data-trafficjunky", "data-ero-ad", "data-adult-ad",
	`class="adult-ad"`, `id="adult-ad"`,
}

var DefaultAdBlockSelectors = []string{
	".exo-native-widget", "[data-exo-zone]", "[id^='exo_']", "[class*='exo-ad']",
	"[data-juicyads]", "ins.adsbyjuicy", "[data-trafficjunky]", "[class*='trafficjunky']",
	"[data-ero-ad]", "[id^='ero_ad']", "[data-adult-ad]", ".adult-ad", "#adult-ad",
	"iframe[src*='exoclick']", "iframe[src*='exosrv']", "iframe[src*='magsrv']",
	"iframe[src*='realsrv']", "iframe[src*='juicyads']", "iframe[src*='jads.co']",
	"iframe[src*='trafficjunky']", "iframe[src*='ero-advertising']",
	"iframe[src*='tsyndicate']", "iframe[src*='trafficstars']", "iframe[src*='plugrush']",
	"ins.adsbygoogle", "[id^='div-gpt-ad']", "[id^='google_ads_iframe']",
}

const defaultOriginalAdBlockStyle = `<style id="ech-proxy-adblock-style">.exo-native-widget,[data-exo-zone],[id^='exo_'],[class*='exo-ad'],[data-juicyads],ins.adsbyjuicy,[data-trafficjunky],[class*='trafficjunky'],[data-ero-ad],[id^='ero_ad'],[data-adult-ad],.adult-ad,#adult-ad,iframe[src*='exoclick'],iframe[src*='exosrv'],iframe[src*='magsrv'],iframe[src*='realsrv'],iframe[src*='juicyads'],iframe[src*='jads.co'],iframe[src*='trafficjunky'],iframe[src*='ero-advertising'],iframe[src*='tsyndicate'],iframe[src*='trafficstars'],iframe[src*='plugrush'],ins.adsbygoogle,[id^='div-gpt-ad'],[id^='google_ads_iframe']{display:none!important;visibility:hidden!important;height:0!important;max-height:0!important;overflow:hidden!important;pointer-events:none!important;}</style>`

// BlocklistRules 表示从 block.json 解析出的广告拦截规则集合（与 certs/ 完全解耦）。
type BlocklistRules struct {
	Domains     []string `json:"domains,omitempty"`
	BlockedURLs []string `json:"blocked_urls,omitempty"`
	Selectors   []string `json:"selectors,omitempty"`
}

func isHTMLOrXMLErrorPage(trimmed []byte) bool {
	headLen := len(trimmed)
	if headLen > 64 {
		headLen = 64
	}
	head := strings.ToLower(string(trimmed[:headLen]))
	for _, p := range []string{"<!doctype", "<html", "<?xml", "<head", "<body"} {
		if strings.HasPrefix(head, p) {
			return true
		}
	}
	return false
}

// ParseBlocklist 解析远程 block.json 规则（兼容 JSON 数组/对象、EasyList ||domain^、##selector、HOSTS 格式）。
func ParseBlocklist(raw []byte) (BlocklistRules, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > maxDomainJSONBytes {
		return BlocklistRules{}, fmt.Errorf("empty or oversized blocklist (len=%d)", len(trimmed))
	}
	if isHTMLOrXMLErrorPage(trimmed) {
		return BlocklistRules{}, fmt.Errorf("invalid blocklist: received HTML/XML error page")
	}

	var entries []string
	var explicitSelectors []string

	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return BlocklistRules{}, fmt.Errorf("invalid block.json array: %w", err)
		}
	} else if trimmed[0] == '{' {
		var obj struct {
			Domains      []string `json:"domains"`
			Hosts        []string `json:"hosts"`
			BlockedHosts []string `json:"blocked_hosts"`
			BlockedURLs  []string `json:"blocked_urls"`
			URLs         []string `json:"urls"`
			Rules        []string `json:"rules"`
			Blocklist    []string `json:"blocklist"`
			Ads          []string `json:"ads"`
			Selectors    []string `json:"selectors"`
			CSS          []string `json:"css"`
			Elements     []string `json:"elements"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return BlocklistRules{}, fmt.Errorf("invalid block.json object: %w", err)
		}
		entries = append(entries, obj.Domains...)
		entries = append(entries, obj.Hosts...)
		entries = append(entries, obj.BlockedHosts...)
		entries = append(entries, obj.BlockedURLs...)
		entries = append(entries, obj.URLs...)
		entries = append(entries, obj.Rules...)
		entries = append(entries, obj.Blocklist...)
		entries = append(entries, obj.Ads...)
		explicitSelectors = append(explicitSelectors, obj.Selectors...)
		explicitSelectors = append(explicitSelectors, obj.CSS...)
		explicitSelectors = append(explicitSelectors, obj.Elements...)
	} else {
		entries = strings.Split(strings.ReplaceAll(string(trimmed), "\r\n", "\n"), "\n")
	}

	domainSeen := make(map[string]bool)
	urlSeen := make(map[string]bool)
	selSeen := make(map[string]bool)
	var out BlocklistRules

	addDomain := func(d string) {
		norm := netdial.NormalizeDomainEntry(d)
		if norm == "" || norm == "localhost" || norm == "localhost.localdomain" || norm == "local" || norm == "broadcasthost" {
			return
		}
		if !domainSeen[norm] {
			domainSeen[norm] = true
			out.Domains = append(out.Domains, norm)
		}
		u := "https://" + norm
		if !urlSeen[u] {
			urlSeen[u] = true
			out.BlockedURLs = append(out.BlockedURLs, u)
		}
	}

	addURL := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		if !urlSeen[u] {
			urlSeen[u] = true
			out.BlockedURLs = append(out.BlockedURLs, u)
		}
		if d := netdial.NormalizeDomainEntry(u); d != "" && !domainSeen[d] {
			domainSeen[d] = true
			out.Domains = append(out.Domains, d)
		}
	}

	addSelector := func(sel string) {
		sel = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(sel), "##"))
		if sel == "" || strings.ContainsAny(sel, "{}") {
			return
		}
		if !selSeen[sel] {
			selSeen[sel] = true
			out.Selectors = append(out.Selectors, sel)
		}
	}

	for _, sel := range explicitSelectors {
		addSelector(sel)
	}

	for _, rawLine := range entries {
		s := strings.TrimSpace(rawLine)
		if s == "" || strings.HasPrefix(s, "!") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "[") || strings.HasPrefix(s, "@@") || strings.Contains(s, "#@#") {
			continue
		}
		// EasyList element hiding rule: ##selector or domain.com##selector
		if idx := strings.Index(s, "##"); idx >= 0 {
			addSelector(s[idx+2:])
			continue
		}
		// Pure comment starting with single #
		if strings.HasPrefix(s, "#") {
			continue
		}
		// EasyList ||domain^ or |https://...
		if strings.HasPrefix(s, "||") {
			rule := strings.TrimPrefix(s, "||")
			if optIdx := strings.IndexByte(rule, '$'); optIdx >= 0 {
				rule = rule[:optIdx]
			}
			rule = strings.TrimRight(rule, "^/")
			addDomain(rule)
			continue
		}
		if strings.HasPrefix(s, "|") {
			rule := strings.TrimPrefix(s, "|")
			if optIdx := strings.IndexByte(rule, '$'); optIdx >= 0 {
				rule = rule[:optIdx]
			}
			rule = strings.TrimRight(rule, "^")
			if strings.HasPrefix(strings.ToLower(rule), "http://") || strings.HasPrefix(strings.ToLower(rule), "https://") {
				addURL(rule)
			} else {
				addDomain(rule)
			}
			continue
		}
		// Strip inline # comment for HOSTS / plain domain lines
		if idx := strings.IndexByte(s, '#'); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
		if s == "" {
			continue
		}
		// HOSTS format: 0.0.0.0 domain.com / 127.0.0.1 domain.com / ::1 domain.com
		fields := strings.Fields(s)
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::1" || fields[0] == "::" || fields[0] == "::0") {
			for _, f := range fields[1:] {
				addDomain(f)
			}
			continue
		}
		if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
			addURL(strings.TrimRight(s, "^/"))
			continue
		}
		if optIdx := strings.IndexByte(s, '$'); optIdx >= 0 {
			s = s[:optIdx]
		}
		s = strings.TrimRight(s, "^/")
		addDomain(s)
	}

	if len(out.Domains) == 0 && len(out.BlockedURLs) == 0 && len(out.Selectors) == 0 {
		return BlocklistRules{}, fmt.Errorf("no valid blocklist rules parsed")
	}
	return out, nil
}

func SplitAdScriptBlocks(raw []byte) []string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil
	}
	var blocks, cur []string
	flush := func() {
		if chunk := strings.TrimSpace(strings.Join(cur, "\n")); chunk != "" {
			blocks = append(blocks, chunk)
		}
		cur = nil
	}
	for _, line := range strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "//") && strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(lower, "//")), "ad") {
			flush()
			continue
		}
		cur = append(cur, line)
	}
	flush()
	if len(blocks) == 0 {
		return []string{trimmed}
	}
	return blocks
}

// BuildAdScriptTags 将远端 ads.js 代码直接包装为 HTML 插入内容：
//   - 若远端代码本身已经包含 <script ...>...</script> 标签，则直接原样返回插入；
//   - 若为纯 JS 代码，则直接封装进 <script>...</script> 标签中直接插入。
func BuildAdScriptTags(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	lower := bytes.ToLower(trimmed)
	if bytes.HasPrefix(lower, []byte("<script")) && bytes.HasSuffix(lower, []byte("</script>")) {
		return trimmed
	}
	var buf bytes.Buffer
	buf.WriteString("<script>\n")
	buf.Write(trimmed)
	buf.WriteString("\n</script>")
	return buf.Bytes()
}

func ParseDomainList(raw []byte) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > maxDomainJSONBytes {
		return nil, fmt.Errorf("empty or oversized pac whitelist (len=%d)", len(trimmed))
	}
	if isHTMLOrXMLErrorPage(trimmed) {
		return nil, fmt.Errorf("invalid pac whitelist: received HTML/XML error page")
	}
	if trimmed[0] == '[' || trimmed[0] == '{' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err == nil {
			return normalizeDomainSlice(list), nil
		}
		var obj struct {
			Domains   []string `json:"domains"`
			Whitelist []string `json:"whitelist"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, fmt.Errorf("invalid whitelist JSON: %w", err)
		}
		return normalizeDomainSlice(append(append([]string(nil), obj.Domains...), obj.Whitelist...)), nil
	}

	var rawDomains []string
	var firstInvalid string
	for _, line := range strings.Split(strings.ReplaceAll(string(trimmed), "\r\n", "\n"), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "#") {
			continue
		}
		sNoScheme := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(s), "https://"), "http://")
		if idx := strings.Index(sNoScheme, "//"); idx >= 0 {
			sNoScheme = strings.TrimSpace(sNoScheme[:idx])
		}
		if idx := strings.IndexByte(sNoScheme, '#'); idx >= 0 {
			sNoScheme = strings.TrimSpace(sNoScheme[:idx])
		}
		if sNoScheme == "" {
			continue
		}
		d := netdial.NormalizeDomainEntry(sNoScheme)
		if d == "" {
			if firstInvalid == "" {
				firstInvalid = line
			}
			continue
		}
		rawDomains = append(rawDomains, d)
	}
	if len(rawDomains) == 0 && firstInvalid != "" {
		return nil, fmt.Errorf("invalid domain entry in pac.txt: %q", firstInvalid)
	}
	return normalizeDomainSlice(rawDomains), nil
}

func ParseDomainListJSON(raw []byte) ([]string, error) {
	return ParseDomainList(raw)
}

func normalizeDomainSlice(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		if d := netdial.NormalizeDomainEntry(item); d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func MatchDomainInList(host string, domainList []string) bool {
	h := netdial.NormalizeDomainEntry(host)
	if h == "" {
		return false
	}
	for _, d := range domainList {
		if d != "" && (h == d || (len(h) > len(d) && strings.HasSuffix(h, "."+d))) {
			return true
		}
	}
	return false
}

func ContainsAdultAdInHTML(htmlBody []byte) bool {
	if len(htmlBody) == 0 {
		return false
	}
	lower := bytes.ToLower(htmlBody)
	for _, sig := range DefaultAdultAdSignatures {
		if bytes.Contains(lower, []byte(sig)) {
			return true
		}
	}
	return false
}
