package echproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
)

// setTLSCert 线程安全地记录后台加载到的真实证书。
func (s *Server) setTLSCert(cert *tls.Certificate) {
	s.tlsCertMu.Lock()
	s.TLSCert = cert
	s.tlsCertMu.Unlock()
}

// currentTLSCert 线程安全地取当前证书（可能为 nil，表示尚未加载完成）。
func (s *Server) currentTLSCert() *tls.Certificate {
	s.tlsCertMu.RLock()
	defer s.tlsCertMu.RUnlock()
	return s.TLSCert
}

// setPlainServer 记录双模监听里的明文 HTTP 服务，供 Shutdown/Close 关闭。
func (s *Server) setPlainServer(srv *http.Server) {
	s.plainMu.Lock()
	s.plainServer = srv
	s.plainMu.Unlock()
}

// closePlainServer 关闭明文 HTTP 服务；graceful 为 true 时先等待在途请求。
func (s *Server) closePlainServer(ctx context.Context, graceful bool) {
	s.plainMu.Lock()
	srv := s.plainServer
	s.plainServer = nil
	s.plainMu.Unlock()
	if srv == nil {
		return
	}
	if graceful && ctx != nil {
		_ = srv.Shutdown(ctx)
		return
	}
	_ = srv.Close()
}

func InitECH(bootstrapIP, ipMode string) error {
	if bootstrapIP != "" {
		cloudflare_ech.SetDoHConfig(DefaultDoHHost, bootstrapIP)
	} else {
		cloudflare_ech.SetDohURL(DefaultPrimaryDoHURL)
	}
	cloudflare_ech.SetFallbackDohURL(DefaultSecondaryDoHURL)
	cloudflare_ech.SetIPMode(netdial.EffectiveIPMode(ipMode))
	if err := cloudflare_ech.InitDefault(); err != nil {
		return fmt.Errorf("ECH client initialization failed: %w", err)
	}
	return nil
}

func retryInitECH(bootstrapIP, ipMode string) {
	for _, wait := range []time.Duration{10 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute} {
		time.Sleep(wait)
		if InitECH(bootstrapIP, ipMode) == nil {
			return
		}
	}
}

func (s *Server) SetIPMode(mode string) {
	norm := netdial.EffectiveIPMode(mode)
	cloudflare_ech.SetIPMode(norm)
	if s == nil {
		return
	}
	s.mu.Lock()
	s.Options.IPMode = norm
	s.mu.Unlock()
	log.Printf("[IPMode] Switched global egress IP mode to: %s", netdial.FormatIPMode(norm))
}

func (s *Server) GetIPMode() string {
	if s == nil {
		return cloudflare_ech.GetIPMode()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return netdial.EffectiveIPMode(s.Options.IPMode)
}

func isLocalFile(p string) bool {
	p = strings.TrimSpace(strings.TrimPrefix(p, "file://"))
	if p == "" || strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func listenWithFallback(primaryAddr, fallbackAddr string, allowOtherPort bool) (net.Listener, string, error) {
	network := "tcp"
	if strings.HasPrefix(primaryAddr, "127.0.0.1") {
		network = "tcp4"
	}
	if ln, err := net.Listen(network, primaryAddr); err == nil {
		return ln, ln.Addr().String(), nil
	} else {
		var candidates []string
		if fallbackAddr != "" && fallbackAddr != primaryAddr {
			candidates = append(candidates, fallbackAddr)
		}
		if allowOtherPort && strings.HasSuffix(primaryAddr, ":8443") {
			candidates = append(candidates, "127.0.0.1:8444", "127.0.0.1:18443")
		}
		for _, cand := range candidates {
			fbNet := "tcp"
			if strings.HasPrefix(cand, "127.0.0.1") {
				fbNet = "tcp4"
			}
			if ln2, err2 := net.Listen(fbNet, cand); err2 == nil {
				log.Printf("WARNING: Port %s busy (%v); switched to %s", primaryAddr, err, ln2.Addr().String())
				return ln2, ln2.Addr().String(), nil
			}
		}
		if allowOtherPort {
			if ln3, err3 := net.Listen("tcp4", "127.0.0.1:0"); err3 == nil {
				log.Printf("WARNING: Port %s busy (%v); switched to %s", primaryAddr, err, ln3.Addr().String())
				return ln3, ln3.Addr().String(), nil
			}
		}
		return nil, primaryAddr, fmt.Errorf("listen on %s: %w", primaryAddr, err)
	}
}
