package echproxy

import (
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"strconv"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/config"
	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
)

// handleSOCKS5Conn 在主监听端口上处理原生 RFC 1928 SOCKS5 连接（HTTP/HTTPS + SOCKS5 混合端口）。
// 支持无认证（0x00）及 RFC 1929 用户名/密码认证（0x02，复用 AuthConfig），
// 目标路由严格经过统一决策链 DecideRoute（Direct / Fallback / NoMITMFragment）。
func handleSOCKS5Conn(conn net.Conn, opts ConnectOptions) {
	defer conn.Close()

	if !opts.Enabled {
		return
	}

	clientIP := ""
	if ra := conn.RemoteAddr(); ra != nil {
		if h, _, err := net.SplitHostPort(ra.String()); err == nil {
			clientIP = h
		} else {
			clientIP = ra.String()
		}
	}

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. 方法协商: VER(1) | NMETHODS(1) | METHODS(1..255)
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	needAuth := opts.Auth != nil && opts.Auth.Enabled()
	if needAuth {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		if !handleSOCKS5UserPassAuth(conn, opts.Auth) {
			return
		}
	} else {
		hasNoAuth := false
		for _, m := range methods {
			if m == 0x00 {
				hasNoAuth = true
				break
			}
		}
		if !hasNoAuth {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	// 2. 请求解析: VER(1) | CMD(1) | RSV(1) | ATYP(1) | DST.ADDR | DST.PORT(2)
	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // 仅支持 CONNECT (0x01)
		writeSOCKS5Reply(conn, 0x07) // Command not supported
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		var ip4 [4]byte
		if _, err := io.ReadFull(conn, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03: // Domain
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return
		}
		if dlen[0] == 0 {
			writeSOCKS5Reply(conn, 0x01)
			return
		}
		dom := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		var ip6 [16]byte
		if _, err := io.ReadFull(conn, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		writeSOCKS5Reply(conn, 0x08) // Address type not supported
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))
	_ = conn.SetDeadline(time.Time{})

	// 3. 安全目标校验与并发限流
	var blocked []string
	if opts.Config != nil && (opts.AdScript == nil || config.IsPortalDomain(host)) {
		_, blocked = opts.Config.Snapshot()
	}
	if err := checkConnectTarget(host, blocked, opts.AllowPrivateTargets); err != nil {
		writeSOCKS5Reply(conn, 0x02) // Connection not allowed by ruleset
		return
	}

	release, ok := opts.Limiter.Acquire(clientIP)
	if !ok {
		writeSOCKS5Reply(conn, 0x01)
		return
	}
	defer release()

	// 4. 统一路由决策链（SOCKS5 客户端不期望 MITM，常规代理走免 MITM 的 DoH + TLS 分片透传）
	ipMode := opts.IPMode
	if ipMode == "" {
		ipMode = cloudflare_ech.GetIPMode()
	}
	dec := DecideRoute(host, opts.AdScript, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), netdial.DialTimeout)
	upConn, dialErr := dialByRouteDecision(ctx, host, port, ipMode, dec)
	cancel()
	if dialErr != nil {
		debugLogf("[SOCKS5] dial %s:%s (%s/%s) failed: %v", host, port, dec.Action, dec.RuleSource, dialErr)
		writeSOCKS5Reply(conn, 0x05) // Connection refused / unreachable
		return
	}

	writeSOCKS5Reply(conn, 0x00) // Succeeded

	idleTimeout := opts.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = DefaultTunnelIdleTimeout
	}
	relay(newDeadlineConn(conn, idleTimeout), newDeadlineConn(upConn, idleTimeout))
}

func handleSOCKS5UserPassAuth(conn net.Conn, auth *AuthConfig) bool {
	var verLen [2]byte
	if _, err := io.ReadFull(conn, verLen[:]); err != nil {
		return false
	}
	if verLen[0] != 0x01 {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	user := make([]byte, int(verLen[1]))
	if len(user) > 0 {
		if _, err := io.ReadFull(conn, user); err != nil {
			return false
		}
	}
	var plen [1]byte
	if _, err := io.ReadFull(conn, plen[:]); err != nil {
		return false
	}
	pass := make([]byte, int(plen[0]))
	if len(pass) > 0 {
		if _, err := io.ReadFull(conn, pass); err != nil {
			return false
		}
	}
	if auth.CheckCredentials(string(user), string(pass)) {
		_, err := conn.Write([]byte{0x01, 0x00})
		return err == nil
	}
	_, _ = conn.Write([]byte{0x01, 0x01})
	return false
}

func writeSOCKS5Reply(conn net.Conn, rep byte) {
	// VER=5, REP=rep, RSV=0, ATYP=1(IPv4), BND.ADDR=0.0.0.0, BND.PORT=0
	_, _ = conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

// dialByRouteDecision 按统一决策链拨号：
//   - RouteDirect: 纯净 DoH/IPMode 直连 TCP（不分片）
//   - RouteFallback: 经 -fallback 上游代理拨号，失败时回退到免 MITM 分片直连
//   - RouteNoMITMFragment / 其他: DoH 解析 + 首包 TLS ClientHello 分片透传（失败且配置了 fallback 时自动兜底）
func dialByRouteDecision(ctx context.Context, host, port, ipMode string, dec RouteDecision) (net.Conn, error) {
	switch dec.Action {
	case RouteDirect:
		return netdial.DialContextIPMode(ctx, host, port, ipMode, netdial.DialTimeout)
	case RouteFallback:
		conn, err := DialViaFallbackProxy(ctx, host, port)
		if err == nil {
			fallbackHitCount.Add(1)
			return conn, nil
		}
		log.Printf("[Tunnel] fallback dial %s:%s failed (%v), retrying with fragmented direct", host, port, err)
		return cloudflare_ech.DialFragmentedTCP(ctx, host, port, ipMode)
	default:
		conn, err := cloudflare_ech.DialFragmentedTCP(ctx, host, port, ipMode)
		if err == nil {
			return conn, nil
		}
		if GetFallbackProxy() != "" {
			if fbConn, fbErr := DialViaFallbackProxy(ctx, host, port); fbErr == nil {
				fallbackHitCount.Add(1)
				log.Printf("[Tunnel] fragmented dial %s:%s failed (%v) -> escaped via fallback proxy", host, port, err)
				return fbConn, nil
			}
		}
		return nil, err
	}
}
