package rewrite

import "sync"

// defaultSensitiveBypassDomains 是内置的高敏感域名默认绕过清单（定长私有数组，防止外部包篡改）。
// 覆盖网银、支付、微信认证（不误伤 mp.weixin.qq.com）、密码管理器、系统更新、成对 OCSP/CRL 信任链及核心账号登录。
var defaultSensitiveBypassDomains = [...]string{
	// 中国主流网银与银联（Banking CN）
	"icbc.com.cn",
	"ccb.com",
	"abchina.com",
	"abchina.com.cn",
	"boc.cn",
	"bankcomm.com",
	"cmbchina.com",
	"psbc.com",
	"pingan.com",
	"spdb.com.cn",
	"cib.com.cn",
	"citicbank.com",
	"cmbc.com.cn",
	"cebbank.com",
	"hxb.com.cn",
	"cgbchina.com.cn",
	"unionpay.com",
	"95516.com",
	// 国际主流银行与券商（Banking Global）
	"chase.com",
	"bankofamerica.com",
	"wellsfargo.com",
	"citi.com",
	"citibank.com",
	"hsbc.com",
	"hsbc.com.hk",
	"hsbc.co.uk",
	"barclays.co.uk",
	"capitalone.com",
	"americanexpress.com",
	"schwab.com",
	"fidelity.com",
	"interactivebrokers.com",
	"wise.com",
	"revolut.com",
	// 支付、钱包与微信认证（Payment & WeChat Auth，保留 mp.weixin.qq.com 正常走代理）
	"alipay.com",
	"alipayobjects.com",
	"tenpay.com",
	"pay.weixin.qq.com",
	"open.weixin.qq.com",
	"login.weixin.qq.com",
	"paypal.com",
	"paypalobjects.com",
	"stripe.com",
	"squareup.com",
	"applepay.apple.com",
	"pay.google.com",
	"adyen.com",
	"braintreegateway.com",
	"checkout.com",
	"visa.com",
	"mastercard.com",
	// 密码管理器与身份认证（Password Managers & Passkeys）
	"1password.com",
	"1password.eu",
	"1password.ca",
	"bitwarden.com",
	"bitwarden.eu",
	"bitwarden.net",
	"keepassxc.org",
	"dashlane.com",
	"lastpass.com",
	"nordpass.com",
	"proton.me",
	"protonpass.me",
	"roboform.com",
	"enpass.io",
	"keepersecurity.com",
	"yubico.com",
	// 操作系统更新与成对 OCSP/CRL 证书信任服务（OS Updates & PKI Trust）
	"windowsupdate.com",
	"update.microsoft.com",
	"download.windowsupdate.com",
	"delivery.mp.microsoft.com",
	"mp.microsoft.com",
	"msftconnecttest.com",
	"ctldl.windowsupdate.com",
	"swscan.apple.com",
	"swdist.apple.com",
	"mesu.apple.com",
	"gdmf.apple.com",
	"xp.apple.com",
	"ocsp.apple.com",
	"ocsp2.apple.com",
	"crl.apple.com",
	"crl.microsoft.com",
	"ocsp.digicert.com",
	"crl.digicert.com",
	"crl3.digicert.com",
	"crl4.digicert.com",
	"ocsp.pki.goog",
	"crl.pki.goog",
	"ocsp.starfieldtech.com",
	"crl.starfieldtech.com",
	"ocsp.verisign.com",
	"crl.verisign.com",
	"ocsp.sectigo.com",
	"crl.sectigo.com",
	"ocsp.usertrust.com",
	"crl.usertrust.com",
	"ocsp.globalsign.com",
	"crl.globalsign.com",
	"ocsp.comodoca.com",
	"crl.comodoca.com",
	"ocsp.entrust.net",
	"crl.entrust.net",
	"ocsp.godaddy.com",
	"crl.godaddy.com",
	"ocsp.r2m01.amazontrust.com",
	"ocsp.sca1b.amazontrust.com",
	// 核心账号登录与 OAuth 强校验域名（Core Auth）
	"accounts.google.com",
	"login.microsoftonline.com",
	"login.live.com",
	"appleid.apple.com",
	"idmsa.apple.com",
}

// defaultDirectBypassDomains 是「直连绕过」清单：
// 覆盖国内网银、支付宝/微信认证、操作系统大流量更新（Windows Update / Apple Update）与成对 OCSP/CRL 信任链。
// 命中此清单的域名只需跳过本地 CA MITM 解密并走 DIRECT，绝不应转交给上游全局代理（-fallback）白白消耗代理流量。
var defaultDirectBypassDomains = [...]string{
	// 中国主流网银与银联（Banking CN）
	"icbc.com.cn",
	"ccb.com",
	"abchina.com",
	"abchina.com.cn",
	"boc.cn",
	"bankcomm.com",
	"cmbchina.com",
	"psbc.com",
	"pingan.com",
	"spdb.com.cn",
	"cib.com.cn",
	"citicbank.com",
	"cmbc.com.cn",
	"cebbank.com",
	"hxb.com.cn",
	"cgbchina.com.cn",
	"unionpay.com",
	"95516.com",
	// 国内支付与微信认证（保留 mp.weixin.qq.com 正常走代理）
	"alipay.com",
	"alipayobjects.com",
	"tenpay.com",
	"pay.weixin.qq.com",
	"open.weixin.qq.com",
	"login.weixin.qq.com",
	// 操作系统更新与成对 OCSP/CRL 证书信任服务（OS Updates & PKI Trust）
	"windowsupdate.com",
	"update.microsoft.com",
	"download.windowsupdate.com",
	"delivery.mp.microsoft.com",
	"mp.microsoft.com",
	"msftconnecttest.com",
	"ctldl.windowsupdate.com",
	"swscan.apple.com",
	"swdist.apple.com",
	"mesu.apple.com",
	"gdmf.apple.com",
	"xp.apple.com",
	"ocsp.apple.com",
	"ocsp2.apple.com",
	"crl.apple.com",
	"crl.microsoft.com",
	"ocsp.digicert.com",
	"crl.digicert.com",
	"crl3.digicert.com",
	"crl4.digicert.com",
	"ocsp.pki.goog",
	"crl.pki.goog",
	"ocsp.starfieldtech.com",
	"crl.starfieldtech.com",
	"ocsp.verisign.com",
	"crl.verisign.com",
	"ocsp.sectigo.com",
	"crl.sectigo.com",
	"ocsp.usertrust.com",
	"crl.usertrust.com",
	"ocsp.globalsign.com",
	"crl.globalsign.com",
	"ocsp.comodoca.com",
	"crl.comodoca.com",
	"ocsp.entrust.net",
	"crl.entrust.net",
	"ocsp.godaddy.com",
	"crl.godaddy.com",
	"ocsp.r2m01.amazontrust.com",
	"ocsp.sca1b.amazontrust.com",
}

// defaultForeignSensitiveBypassDomains 是境外高敏感绕过清单（国际银行、境外支付、密码管理器及境外核心账号登录）。
// 在配置了 -fallback 时可走上游代理，跳过本地 CA MITM。
var defaultForeignSensitiveBypassDomains = [...]string{
	"chase.com",
	"bankofamerica.com",
	"wellsfargo.com",
	"citi.com",
	"citibank.com",
	"hsbc.com",
	"hsbc.com.hk",
	"hsbc.co.uk",
	"barclays.co.uk",
	"capitalone.com",
	"americanexpress.com",
	"schwab.com",
	"fidelity.com",
	"interactivebrokers.com",
	"wise.com",
	"revolut.com",
	"paypal.com",
	"paypalobjects.com",
	"stripe.com",
	"squareup.com",
	"applepay.apple.com",
	"pay.google.com",
	"adyen.com",
	"braintreegateway.com",
	"checkout.com",
	"visa.com",
	"mastercard.com",
	"1password.com",
	"1password.eu",
	"1password.ca",
	"bitwarden.com",
	"bitwarden.eu",
	"bitwarden.net",
	"keepassxc.org",
	"dashlane.com",
	"lastpass.com",
	"nordpass.com",
	"proton.me",
	"protonpass.me",
	"roboform.com",
	"enpass.io",
	"keepersecurity.com",
	"yubico.com",
	"accounts.google.com",
	"login.microsoftonline.com",
	"login.live.com",
	"appleid.apple.com",
	"idmsa.apple.com",
}

// defaultSensitiveBypassNormalized 使用 sync.OnceValue 预计算归一化后的只读兜底快照，
// 避免在空表/远端不可达时每次 CONNECT / BypassList() 重复分配和归一化。
var defaultSensitiveBypassNormalized = sync.OnceValue(func() []string {
	return normalizeDomainSlice(defaultSensitiveBypassDomains[:])
})

var defaultDirectBypassNormalized = sync.OnceValue(func() []string {
	return normalizeDomainSlice(defaultDirectBypassDomains[:])
})

var defaultForeignSensitiveBypassNormalized = sync.OnceValue(func() []string {
	return normalizeDomainSlice(defaultForeignSensitiveBypassDomains[:])
})

// DefaultSensitiveBypassDomains 返回内置高敏感绕过域名清单的只读副本。
func DefaultSensitiveBypassDomains() []string {
	return append([]string(nil), defaultSensitiveBypassNormalized()...)
}

// DefaultDirectBypassDomains 返回仅直连绕过（绝不走上游全局代理）的内置域名清单副本。
func DefaultDirectBypassDomains() []string {
	return append([]string(nil), defaultDirectBypassNormalized()...)
}

// MergeWithDefaultSensitiveBypass 将用户/远端 bypass.txt 列表与全部内置高敏感绕过域名合并去重。
func MergeWithDefaultSensitiveBypass(domains []string) []string {
	if len(domains) == 0 {
		return append([]string(nil), defaultSensitiveBypassNormalized()...)
	}
	base := defaultSensitiveBypassNormalized()
	merged := make([]string, 0, len(base)+len(domains))
	merged = append(merged, base...)
	merged = append(merged, domains...)
	return normalizeDomainSlice(merged)
}

// MergeWithForeignSensitiveBypass 将用户/远端 bypass.txt 与境外高敏感域名合并去重，
// 不混入国内网银/系统更新/OCSP 等直连绕过域（那些域名由 DefaultDirectBypassDomains 单独直连）。
func MergeWithForeignSensitiveBypass(domains []string) []string {
	base := defaultForeignSensitiveBypassNormalized()
	if len(domains) == 0 {
		return append([]string(nil), base...)
	}
	merged := make([]string, 0, len(base)+len(domains))
	merged = append(merged, base...)
	merged = append(merged, domains...)
	return normalizeDomainSlice(merged)
}
