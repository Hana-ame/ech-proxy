package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy"
	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
)

// runTransportProbe 逐个通道打一次真实请求，用来定位「all transport modes failed」到底是哪条链路挂了。
//
//	ech-proxy probe -host steamcommunity.com
//	ech-proxy probe -host steamcommunity.com -mode fragment -ip 4 -timeout 30s
//
// 只有 -host 必填；-mode 省略时按 probeDefaultModes 全跑一遍，逐个打印状态码与错误。
// 该子命令不启动监听、不动系统代理、不碰 hosts，纯一次性诊断。
func runTransportProbe(cmd CLICommand, out io.Writer) int {
	host := strings.TrimSpace(cmd.ProbeHost)
	if host == "" {
		fmt.Fprintln(out, "ERROR: probe 需要 -host <域名>（例如：ech-proxy probe -host steamcommunity.com）")
		return 2
	}
	host = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(host), "http://"), "https://")
	if idx := strings.Index(host, "/"); idx >= 0 {
		host = host[:idx]
	}
	ipMode := strings.TrimSpace(cmd.IPMode)
	if ipMode == "" {
		ipMode = "v4"
	}
	path := strings.TrimSpace(cmd.ProbePath)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	timeout := cmd.ProbeTimeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}

	if err := echproxy.InitECH(cmd.BootstrapIP, ipMode); err != nil {
		fmt.Fprintf(out, "WARNING: InitECH failed (%v) — 继续，但 DoH 解析可能退化\n", err)
	}

	// 通道选择走专用 -transport，不用全局 -mode（后者只接受运行方案名）。
	// "" / "all" / "auto" / "smart" 都表示「全跑一遍」。
	modes := probeDefaultModes
	switch m := strings.ToLower(strings.TrimSpace(cmd.ProbeMode)); m {
	case "", "all", "auto", "smart":
	default:
		modes = []string{m}
	}

	fb := echproxy.GetFallbackProxy()
	if fb == "" {
		fb = "(未配置，-fallback 可指定)"
	}
	fmt.Fprintf(out, "probe https://%s%s  ipmode=%s  timeout=%v  fallback=%s\n", host, path, ipMode, timeout, fb)
	fmt.Fprintf(out, "%-9s %-8s %-10s %s\n", "MODE", "STATUS", "LATENCY", "RESULT")
	anyOK := false
	for _, mode := range modes {
		code, bytes, d, viaFallback, err := probeOnce(host, path, mode, ipMode, timeout)
		if err != nil {
			fmt.Fprintf(out, "%-9s %-8s %-10v FAIL %v\n", mode, "-", d.Truncate(time.Millisecond), err)
			continue
		}
		anyOK = true
		suffix := ""
		if viaFallback {
			suffix = fmt.Sprintf(" [via fallback %s]", echproxy.GetFallbackProxy())
		}
		fmt.Fprintf(out, "%-9s %-8d %-10v OK %d bytes%s\n", mode, code, d.Truncate(time.Millisecond), bytes, suffix)
	}
	if !anyOK {
		return 1
	}
	return 0
}

const probeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// probeOnce 用指定通道打一次真实请求。viaFallback=true 表示该通道直连失败、
// 结果实际来自上游兜底代理（-fallback），说明「本机可通，只是 ECH/分片链路被封」。
func probeOnce(host, path, mode, ipMode string, timeout time.Duration) (code int, n int64, d time.Duration, viaFallback bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return 0, 0, 0, false, err
	}
	req.Host = host
	req.Header.Set("User-Agent", probeUserAgent)
	req.Header.Set("Accept", "*/*")
	start := time.Now()
	resp, err := cloudflare_ech.RoundTrip(req, mode, ipMode)
	elapsed := time.Since(start)
	if err == nil {
		defer func() {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
		}()
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		return resp.StatusCode, n, elapsed, false, nil
	}

	// 通道全挂时唯一出路是上游代理。不显式试一次就会得出「此站不可达」的假结论：
	// 实测 manhuagui.com 的 107.189.8.124 在建连阶段就被黑洞，fragment/sni/race 全超时，
	// 但经本机 v2ray (127.0.0.1:10809) 可在 1.5s 内拿到 301。
	fbResp, fbErr, fbElapsed := probeViaFallback(host, path, timeout)
	if fbErr == nil && fbResp != nil {
		defer func() {
			if fbResp.Body != nil {
				_ = fbResp.Body.Close()
			}
		}()
		fbn, _ := io.Copy(io.Discard, io.LimitReader(fbResp.Body, 64*1024))
		return fbResp.StatusCode, fbn, fbElapsed, true, nil
	}
	if fbErr != nil {
		return 0, 0, elapsed, false, fmt.Errorf("%w; fallback(%s) 也失败: %v", err, echproxy.GetFallbackProxy(), fbErr)
	}
	return 0, 0, elapsed, false, err
}

// probeViaFallback 经已配置的上游兜底代理发一次请求。未配置兜底时直接返回空，不视为失败。
func probeViaFallback(host, path string, timeout time.Duration) (*http.Response, error, time.Duration) {
	if echproxy.GetFallbackProxy() == "" {
		return nil, nil, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return nil, err, 0
	}
	req.Host = host
	req.Header.Set("User-Agent", probeUserAgent)
	req.Header.Set("Accept", "*/*")
	start := time.Now()
	resp, err := echproxy.FallbackRoundTrip(req)
	return resp, err, time.Since(start)
}

// probeDefaultModes 是 runTransportProbe 未指定 -transport 时逐个尝试的通道顺序：
// 非 ECH 通道优先，ECH 通道最后（与线上 auto 的 SNI 阶段先于 ECH 阶段一致；
// 带 0xfe0d ECH 扩展的连接可能触发短暂 RST 连坐，排在前面会污染后续诊断）。
var probeDefaultModes = []string{"direct", "fragment", "sni-front", "sni-none", "ech-cf", "ech-self", "quic"}
