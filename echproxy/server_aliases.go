package echproxy

import (
	"github.com/Hana-ame/ech-proxy/echproxy/certstore"
	"github.com/Hana-ame/ech-proxy/echproxy/config"
	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/logger"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"github.com/Hana-ame/ech-proxy/echproxy/rewrite"
)

type (
	Config          = config.Config
	UpstreamConfig  = config.UpstreamConfig
	UpstreamMap     = config.UpstreamMap
	WildcardRule    = config.WildcardRule
	ValidationIssue = config.ValidationIssue
	CertStore       = certstore.Store
	AdScriptManager = rewrite.AdScriptManager
	AdScriptOptions = rewrite.AdScriptOptions
	BlocklistRules  = rewrite.BlocklistRules
	// WhitelistSourceOptions / WhitelistSource 是「本地 pac.txt 优先」的来源解析类型。
	WhitelistSourceOptions = rewrite.WhitelistSourceOptions
	WhitelistSource        = rewrite.WhitelistSource
	Logger                 = logger.Manager
	LoggerOptions          = logger.Options
)

var (
	ParseConfig               = config.Parse
	LoadConfig                = config.Load
	ValidateConfig            = config.Validate
	FormatConfigIssues        = config.FormatIssues
	ConfigHasErrors           = config.HasErrors
	GenerateHostsBlock        = config.GenerateHostsBlock
	ApplyHostsBlock           = config.ApplyHostsBlock
	RemoveHostsBlock          = config.RemoveHostsBlock
	DefaultSystemHostsPath    = config.DefaultSystemHostsPath
	GeneratePAC               = config.GeneratePAC
	GeneratePACWithRules      = config.GeneratePACWithRules
	GeneratePACWithAllRules   = config.GeneratePACWithAllRules
	FetchBytes                = netdial.FetchBytes
	CleanHost                 = netdial.CleanHost
	ExtractPort               = netdial.ExtractPort
	IsPort443                 = netdial.IsPort443
	NormalizeLoopbackHostPort = netdial.NormalizeLoopbackHostPort
	ValidateIPMode            = netdial.ValidateIPMode
	NormalizeIPMode           = netdial.NormalizeIPMode
	EffectiveIPMode           = netdial.EffectiveIPMode
	FormatIPMode              = netdial.FormatIPMode
	DefaultIPMode             = netdial.DefaultIPMode
	NewCertStore              = certstore.NewStore
	DefaultDataDir            = certstore.DefaultDataDir
	MatchWildcardForTest      = config.MatchWildcard
	DefaultUpstreamConfigURL  = config.DefaultConfigURL

	NewAdScriptManager      = rewrite.NewAdScriptManager
	ParseDomainList         = rewrite.ParseDomainList
	ParseDomainListJSON     = rewrite.ParseDomainListJSON
	ParseBlocklist          = rewrite.ParseBlocklist
	BuildAdScriptTags       = rewrite.BuildAdScriptTags
	SplitAdScriptBlocks     = rewrite.SplitAdScriptBlocks
	MatchDomainInList       = rewrite.MatchDomainInList
	ContainsAdultAdInHTML   = rewrite.ContainsAdultAdInHTML
	DefaultAdScriptURL      = rewrite.DefaultAdScriptURL
	DefaultWhitelistURL     = rewrite.DefaultWhitelistURL
	DefaultBypassURL        = rewrite.DefaultBypassURL
	DefaultAdultSitesURL    = rewrite.DefaultAdultSitesURL
	DefaultBlocklistURL     = rewrite.DefaultBlocklistURL
	DefaultAdScriptInterval = rewrite.DefaultAdScriptUpdateInterval
	// 本地 pac.txt 优先：解析与探测入口统一从 rewrite 暴露，避免 win/ 与 echproxy/ 各写一份判定。
	ResolveWhitelistSource          = rewrite.ResolveWhitelistSource
	ResolveBypassSource             = rewrite.ResolveBypassSource
	DefaultDirectBypassDomains      = rewrite.DefaultDirectBypassDomains
	MergeWithDefaultSensitiveBypass = rewrite.MergeWithDefaultSensitiveBypass
	MergeWithForeignSensitiveBypass = rewrite.MergeWithForeignSensitiveBypass
	DefaultLocalWhitelistCandidates = rewrite.DefaultLocalWhitelistCandidates
	DefaultLocalBypassCandidates    = rewrite.DefaultLocalBypassCandidates
	IsLocalWhitelistSource          = rewrite.IsLocalWhitelistSource
	LocalWhitelistFileName          = rewrite.LocalWhitelistFileName
	LocalBypassFileName             = rewrite.LocalBypassFileName
	WhitelistKindExplicit           = rewrite.WhitelistKindExplicit
	WhitelistKindLocal              = rewrite.WhitelistKindLocal
	WhitelistKindRemote             = rewrite.WhitelistKindRemote
	DefaultPrimaryDoHURL            = cloudflare_ech.DefaultPrimaryDoHURL
	DefaultSecondaryDoHURL          = cloudflare_ech.DefaultSecondaryDoHURL
	DefaultDoHHost                  = cloudflare_ech.DefaultDoHHost
	DefaultSNIDomains               = cloudflare_ech.DefaultSNIDomains
	NextDefaultSNIServerName        = cloudflare_ech.NextDefaultSNIServerName
	SetGlobalIPMode                 = cloudflare_ech.SetIPMode
	GetGlobalIPMode                 = cloudflare_ech.GetIPMode
	SetECHHTTP3                     = cloudflare_ech.SetECHHTTP3
	GetECHHTTP3                     = cloudflare_ech.GetECHHTTP3
	InitLogger                      = logger.Init
	NewLogger                       = logger.NewManager
	DefaultLogger                   = logger.Default
	EnsureDefaultLogger             = logger.EnsureDefault
	DefaultLogDir                   = logger.DefaultLogDir
	RecordFatalError                = logger.RecordFatalError
	RecoverAndLog                   = logger.RecoverAndLog
	SafeGo                          = logger.SafeGo
	CleanLogs                       = logger.CleanLogs
)
