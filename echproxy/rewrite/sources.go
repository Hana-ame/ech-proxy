package rewrite

import "strings"

// WhitelistSourceKind 的值（白名单 / 绕过清单来源类别）。
const (
	// WhitelistKindExplicit 表示来源由用户显式指定（-whitelist-url / -bypass-url / 环境变量）。
	WhitelistKindExplicit = "explicit"
	// WhitelistKindRemote 表示来源是内置的在线默认地址。
	WhitelistKindRemote = "remote"
)

// WhitelistSourceOptions 是 ResolveWhitelistSource / ResolveBypassSource 的输入。
type WhitelistSourceOptions struct {
	// ExplicitURL 是用户显式指定的来源（-whitelist-url / -bypass-url / 环境变量）。
	ExplicitURL string
}

// WhitelistSource 是白名单 / 绕过清单来源的解析结果。
type WhitelistSource struct {
	URL       string
	Kind      string
	Warnings  []string
	LocalPath string
}

// ResolveWhitelistSource 决定 PAC 白名单的实际来源：显式地址优先，否则使用在线默认地址。
func ResolveWhitelistSource(opts WhitelistSourceOptions) WhitelistSource {
	out := WhitelistSource{URL: DefaultWhitelistURL, Kind: WhitelistKindRemote}
	if u := strings.TrimSpace(opts.ExplicitURL); u != "" {
		out.URL = u
		out.Kind = WhitelistKindExplicit
	}
	return out
}

// ResolveBypassSource 决定绕过清单的实际来源：显式地址优先，否则使用在线默认地址。
func ResolveBypassSource(opts WhitelistSourceOptions) WhitelistSource {
	out := WhitelistSource{URL: DefaultBypassURL, Kind: WhitelistKindRemote}
	if u := strings.TrimSpace(opts.ExplicitURL); u != "" {
		out.URL = u
		out.Kind = WhitelistKindExplicit
	}
	return out
}
