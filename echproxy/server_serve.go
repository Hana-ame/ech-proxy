package echproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/config"
	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
)

func (s *Server) Serve() error {
	if s.IsTLS {
		return s.serveDualModeTLS()
	}
	if s.connectOpts.Enabled {
		return s.servePlainMixedHTTPAndSOCKS5()
	}
	return s.HTTPServer.Serve(s.Listener)
}

// servePlainMixedHTTPAndSOCKS5 在无 TLS 模式（如 Android 无证书免 MITM 模式）下，
// 通过首字节探测在同一端口同时提供 HTTP/CONNECT 与 SOCKS5 混合代理。
func (s *Server) servePlainMixedHTTPAndSOCKS5() error {
	plainChan := &chanListener{addr: s.Listener.Addr(), ch: make(chan net.Conn, 512), done: make(chan struct{})}
	SafeGo("servePlainMixed-HTTP", func() {
		_ = s.HTTPServer.Serve(plainChan)
	})
	for {
		rawConn, err := s.Listener.Accept()
		if err != nil {
			plainChan.Close()
			if errors.Is(err, net.ErrClosed) {
				return http.ErrServerClosed
			}
			return err
		}
		SafeGo("servePlainMixed-AcceptConn", func() {
			_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
			br := bufio.NewReaderSize(rawConn, 4096)
			first, perr := br.Peek(1)
			_ = rawConn.SetReadDeadline(time.Time{})
			if perr != nil {
				_ = rawConn.Close()
				return
			}
			wrapped := &bufferedConn{Conn: rawConn, r: br}
			if first[0] == 0x05 {
				co := s.currentConnectOpts()
				handleSOCKS5Conn(wrapped, co)
				return
			}
			select {
			case plainChan.ch <- wrapped:
			case <-plainChan.done:
				_ = rawConn.Close()
			}
		})
	}
}

func (s *Server) serveDualModeTLS() error {
	tlsChan := &chanListener{addr: s.Listener.Addr(), ch: make(chan net.Conn, 512), done: make(chan struct{})}
	plainChan := &chanListener{addr: s.Listener.Addr(), ch: make(chan net.Conn, 512), done: make(chan struct{})}

	SafeGo("serveDualModeTLS-TLS", func() {
		_ = s.HTTPServer.Serve(tls.NewListener(tlsChan, s.HTTPServer.TLSConfig))
	})
	SafeGo("serveDualModeTLS-Plain", func() {
		plainSrv := &http.Server{
			Handler:           s.HTTPServer.Handler,
			ReadHeaderTimeout: s.HTTPServer.ReadHeaderTimeout,
			IdleTimeout:       s.HTTPServer.IdleTimeout,
			ErrorLog:          s.HTTPServer.ErrorLog,
		}
		// 挂到 Server 上，否则 Shutdown/Close 完全管不到它：PAC 主线下浏览器发来的
		// HTTP / CONNECT 流量几乎全走这个明文分支，退出时这些连接会一直滞留、泄漏 FD。
		s.setPlainServer(plainSrv)
		_ = plainSrv.Serve(plainChan)
	})

	for {
		rawConn, err := s.Listener.Accept()
		if err != nil {
			tlsChan.Close()
			plainChan.Close()
			if errors.Is(err, net.ErrClosed) {
				return http.ErrServerClosed
			}
			return err
		}
		SafeGo("serveDualModeTLS-AcceptConn", func() {
			_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
			br := bufio.NewReaderSize(rawConn, 4096)
			first, perr := br.Peek(1)
			_ = rawConn.SetReadDeadline(time.Time{})
			if perr != nil {
				_ = rawConn.Close()
				return
			}
			wrapped := &bufferedConn{Conn: rawConn, r: br}
			if first[0] == 0x05 && s.connectOpts.Enabled {
				co := s.currentConnectOpts()
				handleSOCKS5Conn(wrapped, co)
				return
			}
			target := plainChan
			if first[0] == 0x16 {
				target = tlsChan
			}
			select {
			case target.ch <- wrapped:
			case <-target.done:
				_ = rawConn.Close()
			}
		})
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

type chanListener struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c, ok := <-l.ch:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		// 排空缓冲区里已在排队、尚未被 Accept 取走的连接。
		// 只关 done 的话，这些 net.Conn 既不会被 Accept 返回，也不会被任何人关闭，
		// 退出时会一直占着 FD（双模监听下最多 128+128 个）。
		draining := true
		for draining {
			select {
			case c := <-l.ch:
				if c != nil {
					_ = c.Close()
				}
			default:
				draining = false
			}
		}
	})
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

func (s *Server) ServeAsync() error {
	SafeGo("ServeAsync", func() {
		if err := s.Serve(); err != nil && err != http.ErrServerClosed {
			RecordFatalError("ServeAsync", err)
		}
	})
	return nil
}

func (s *Server) currentConnectOpts() ConnectOptions {
	co := s.connectOpts
	co.IPMode = cloudflare_ech.GetIPMode()
	if s.CertStore != nil {
		co.PortalCert = s.CertStore.PortalCert()
	}
	return co
}

func (s *Server) persistRouteCache() {
	if s.DataDir != "" {
		_ = config.SaveRouteCacheFile(s.DataDir, cloudflare_ech.ExportRouteCache())
	}
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.persistRouteCache()
	if s.bgCancel != nil {
		s.bgCancel()
	}
	if s.AdScript != nil {
		s.AdScript.Stop()
	}
	if s.Listener != nil {
		_ = s.Listener.Close()
	}
	// 双模监听下的明文 HTTP 服务是独立实例，必须单独优雅关闭，
	// 否则 PAC 主线下的大量明文连接会带着 FD 一起滞留到进程退出。
	s.closePlainServer(ctx, true)
	if s.HTTPServer != nil {
		return s.HTTPServer.Shutdown(ctx)
	}
	return nil
}

func (s *Server) Close() error {
	s.persistRouteCache()
	if s.bgCancel != nil {
		s.bgCancel()
	}
	if s.AdScript != nil {
		s.AdScript.Stop()
	}
	if s.Listener != nil {
		_ = s.Listener.Close()
	}
	s.closePlainServer(nil, false)
	if s.HTTPServer != nil {
		return s.HTTPServer.Close()
	}
	return nil
}

func BuildVersionInfo() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	var rev, t, dirty string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			if len(s.Value) > 8 {
				rev = s.Value[:8]
			} else {
				rev = s.Value
			}
		case "vcs.time":
			t = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "-dirty"
			}
		}
	}
	if rev == "" {
		return info.GoVersion
	}
	return fmt.Sprintf("%s%s (%s, %s)", rev, dirty, t, info.GoVersion)
}

func (s *Server) PrintBanner(localIP string) {
	listenPort := fmt.Sprintf("%d", s.Port)
	fmt.Printf("=== ECH Proxy [%s] ===\n", BuildVersionInfo())
	switch {
	case s.Options.LocalProxy:
		fmt.Printf("  Scheme: 443 Local Transparent Proxy (.*.443.exe only)\n")
	case s.Options.PortalMode:
		fmt.Printf("  Scheme: 8443 Real-Cert Portal Proxy (Silent Compatibility / Mobile App)\n")
	default:
		fmt.Printf("  Scheme: PAC HTTPS MITM Proxy [Mainstream] (Local CA + DoH/SNI/ECH/Fragment + pac.txt + block.json + ads.js)\n")
	}
	fmt.Printf("  Listening: %s\n", s.Options.Addr)
	if !s.Options.LocalProxy && !s.Options.PortalMode {
		if s.Options.AllMode {
			fmt.Printf("  Routing Scope: ALL Mode (-all)\n")
		} else {
			// 白名单来源可能是本地 pac.txt（默认优先）或在线地址，横幅必须显示真实来源，
			// 否则用户放了本地 pac.txt 却仍看到在线 URL，会误判「本地文件没生效」。
			source := DefaultWhitelistURL
			if s.AdScript != nil {
				source = s.AdScript.WhitelistSourceLabel()
			}
			fmt.Printf("  Routing Scope: PAC Whitelist (%s)\n", source)
		}
		pacSuffix := ""
		if s.Options.AllMode {
			pacSuffix = "?mode=all"
		}
		fmt.Printf("  PAC URL: http://127.0.0.1:%s/proxy.pac%s\n", listenPort, pacSuffix)
		fmt.Printf("  Mixed Proxy: HTTP/HTTPS + SOCKS5 on 127.0.0.1:%s (No-MITM Fragment + Cert-Pinning Auto-Heal)\n", listenPort)
		fmt.Printf("  Control Panel: http://127.0.0.1:%s/\n", listenPort)
	}
	fmt.Printf("  Egress IP Mode: %s (flags: -4 / -6 / -dual)\n", netdial.FormatIPMode(s.GetIPMode()))
	fmt.Printf("  DoH Endpoints: Primary=%s | Secondary=%s\n", DefaultPrimaryDoHURL, DefaultSecondaryDoHURL)
	if s.CertStore != nil {
		fmt.Printf("  CA Cert: %s (http://127.0.0.1:%s/ca.pem)\n", s.CertStore.CAPath(), listenPort)
	}
	fmt.Printf("=================\n")
}
