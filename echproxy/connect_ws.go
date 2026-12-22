package echproxy

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
)

// isWebSocketUpgrade 判断请求是否为 HTTP/1.1 WebSocket 升级（Upgrade: websocket）。
func isWebSocketUpgrade(r *http.Request) bool {
	if r == nil {
		return false
	}
	if !strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

// dialWebSocketUpstream 为 MITM 隧道内的 WebSocket 升级建立到上游的原始连接。
//   - TLS 目标（wss://）：先尝试标准直连 TLS（快速超时），失败后再走 ech.DialRawTLS（DoH + uTLS + ClientHello 分片）；
//   - 明文目标（ws://）：直接走 dialConnectFn。
func dialWebSocketUpstream(ctx context.Context, host, port string, upstreamTLS bool, ipMode string) (net.Conn, error) {
	if !upstreamTLS {
		return dialConnectFn(ctx, host, port, ipMode)
	}
	if port == "" {
		port = "443"
	}
	directCtx, directCancel := context.WithTimeout(ctx, 3*time.Second)
	raw, err := dialConnectFn(directCtx, host, port, ipMode)
	directCancel()
	if err == nil {
		tc := tls.Client(raw, &tls.Config{
			ServerName: host,
			RootCAs:    netdial.RootPool(),
			MinVersion: tls.VersionTLS12,
		})
		hctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		hsErr := tc.HandshakeContext(hctx)
		cancel()
		if hsErr == nil {
			return tc, nil
		}
		_ = raw.Close()
		err = hsErr
	}
	if port == "443" && net.ParseIP(host) == nil {
		if c, derr := cloudflare_ech.DialRawTLS(ctx, host, ipMode); derr == nil {
			return c, nil
		} else if err == nil {
			err = derr
		}
	}
	return nil, err
}

// writeRawUpgradeRequest 把 WebSocket 升级请求原样写给上游。
// 与普通 HTTP 转发相反，这里必须保留 Connection / Upgrade / Sec-WebSocket-* 等逐跳头。
func writeRawUpgradeRequest(w io.Writer, req *http.Request, targetHost, targetPort string) error {
	uri := req.RequestURI
	if uri == "" && req.URL != nil {
		uri = req.URL.RequestURI()
	}
	if uri == "" {
		uri = "/"
	}
	host := req.Host
	if host == "" {
		if targetPort != "" && targetPort != "443" && targetPort != "80" {
			host = net.JoinHostPort(targetHost, targetPort)
		} else {
			host = targetHost
		}
	}
	var sb strings.Builder
	sb.WriteString(req.Method)
	sb.WriteByte(' ')
	sb.WriteString(uri)
	sb.WriteString(" HTTP/1.1\r\n")
	sb.WriteString("Host: ")
	sb.WriteString(host)
	sb.WriteString("\r\n")
	for k, vs := range req.Header {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vs {
			sb.WriteString(k)
			sb.WriteString(": ")
			sb.WriteString(v)
			sb.WriteString("\r\n")
		}
	}
	sb.WriteString("\r\n")
	_, err := io.WriteString(w, sb.String())
	return err
}

// serveWebSocketMITM 在 CONNECT MITM 隧道内完成 WebSocket 升级并转入双向字节流 relay。
// 返回后该请求的生命周期完全由本函数接管。
func serveWebSocketMITM(w http.ResponseWriter, req *http.Request, targetHost, targetPort string, upstreamTLS bool, opts ConnectOptions) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket: connection hijacking unsupported", http.StatusNotImplemented)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	clientConn = newPrefixConn(clientConn, clientBuf)

	upConn, derr := dialWebSocketUpstream(req.Context(), targetHost, targetPort, upstreamTLS, opts.IPMode)
	if derr != nil {
		_ = clientConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		_ = clientConn.Close()
		return
	}

	if werr := writeRawUpgradeRequest(upConn, req, targetHost, targetPort); werr != nil {
		_ = upConn.Close()
		_ = clientConn.Close()
		return
	}

	idleTimeout := opts.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = DefaultTunnelIdleTimeout
	}
	relay(newDeadlineConn(clientConn, idleTimeout), newDeadlineConn(upConn, idleTimeout))
}
