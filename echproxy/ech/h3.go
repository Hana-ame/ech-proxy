package cloudflare_ech

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var (
	// echH3Enabled 控制是否启用 HTTP/3 作为 ECH 通道的备选回退方案（默认关闭）。
	// 严格仅限 ECH 通道（client.go）使用，SNI 伪装与 Fragment 通道绝不使用 HTTP/3。
	echH3Enabled atomic.Bool

	h3ClientsMu sync.Mutex
	h3Clients   = map[string]*http.Client{}
)

// SetECHHTTP3 开启或关闭 ECH 通道的 HTTP/3 备选回退（热切换，无需重启）。
// 关闭时立即清理已缓存的 HTTP/3 QUIC 连接，避免残留 UDP 套接字。
func SetECHHTTP3(enabled bool) {
	prev := echH3Enabled.Swap(enabled)
	if prev != enabled {
		log.Printf("[ECH] HTTP/3 fallback for ECH channel set to: %v (SNI/Fragment never use HTTP/3)", enabled)
	}
	if !enabled {
		closeECHHTTP3Clients()
	}
}

// GetECHHTTP3 返回当前是否开启了 ECH 通道的 HTTP/3 备选方案（默认 false）。
func GetECHHTTP3() bool {
	return echH3Enabled.Load()
}

func closeECHHTTP3Clients() {
	h3ClientsMu.Lock()
	old := h3Clients
	h3Clients = map[string]*http.Client{}
	h3ClientsMu.Unlock()

	for _, cli := range old {
		if cli == nil {
			continue
		}
		if tr, ok := cli.Transport.(*http3.Transport); ok {
			_ = tr.Close()
		}
	}
}

// closeECHHTTP3IdleConnections 只回收空闲的 H3 连接，不打断正在传输的流。
//
// 用于 ECH 配置热更新的场景：http3.Transport.Close() 会直接拆掉所有 QUIC 连接，
// 把此刻正在下载的视频 / 大文件在刷新边界上掐断；而配置更新只需要让新连接用新
// 配置即可，老的空闲连接顺手回收就行。
func closeECHHTTP3IdleConnections() {
	h3ClientsMu.Lock()
	old := h3Clients
	h3Clients = map[string]*http.Client{}
	h3ClientsMu.Unlock()

	for _, cli := range old {
		if cli == nil {
			continue
		}
		if tr, ok := cli.Transport.(*http3.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

func newECHHTTP3Client(echConfig []byte, ipMode string, force bool) *http.Client {
	cfgCopy := append([]byte(nil), echConfig...)
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:                     tls.VersionTLS13,
			EncryptedClientHelloConfigList: cfgCopy,
		},
		QUICConfig: &quic.Config{
			HandshakeIdleTimeout: 4 * time.Second,
			MaxIdleTimeout:       30 * time.Second,
		},
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if port == "" {
				port = "443"
			}
			mode := netdial.NormalizeIPMode(ipMode)
			if mode == "" {
				mode = currentConfig().ipMode
			}
			mode = netdial.EffectiveIPMode(mode)

			dialIPs, derr := ResolveHostIPsByMode(ctx, shellDomain, mode)
			if derr != nil || len(dialIPs) == 0 {
				return nil, fmt.Errorf("ECH HTTP/3 resolve %s (%s): %w", shellDomain, mode, derr)
			}
			dialIPs = netdial.OrderIPsHealthyFirst(dialIPs)
			maxTry := len(dialIPs)
			if maxTry > 3 {
				maxTry = 3
			}

			perHostTLS := tlsCfg.Clone()
			if perHostTLS == nil {
				perHostTLS = &tls.Config{}
			}
			perHostTLS.ServerName = host
			perHostTLS.MinVersion = tls.VersionTLS13
			perHostTLS.EncryptedClientHelloConfigList = cfgCopy
			perHostTLS.NextProtos = []string{http3.NextProtoH3}
			// 交由统一证书核对函数 validateUpstreamCert 校验真实域名与有效期
			perHostTLS.InsecureSkipVerify = true
			// 「强行访问」必须显式注入校验 ctx：quic-go 传进来的 ctx 不保证携带
			// 请求 ctx 上的 value，否则该通道的强行访问会静默失效。
			certCtx := ctx
			if force {
				certCtx = WithAllowBadCert(ctx)
			}
			perHostTLS.VerifyConnection = func(cs tls.ConnectionState) error {
				return validateUpstreamCert(certCtx, host, cs.PeerCertificates)
			}

			var lastErr error
			for i := 0; i < maxTry; i++ {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				ip := dialIPs[i]
				dialCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				qConn, qErr := quic.DialAddrEarly(dialCtx, net.JoinHostPort(ip, port), perHostTLS, qCfg)
				cancel()
				if qErr == nil {
					netdial.ClearBadIP(ip)
					return qConn, nil
				}
				if IsCertError(qErr) {
					return nil, qErr
				}
				if ctx.Err() == nil && isIPUnreachableError(qErr) {
					netdial.MarkBadIP(ip)
				}
				lastErr = qErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("ECH HTTP/3 dial failed for all candidate IPs")
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   0,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func getECHHTTP3Client(ipMode string, force bool) (*http.Client, error) {
	mode := netdial.NormalizeIPMode(ipMode)
	if mode == "" {
		mode = currentConfig().ipMode
	}
	mode = netdial.EffectiveIPMode(mode)
	// 同 ECH-H2：未做证书校验的「强行访问」连接必须独占一套池。
	cacheKey := mode
	if force {
		cacheKey += "|force"
	}

	h3ClientsMu.Lock()
	if c, ok := h3Clients[cacheKey]; ok {
		h3ClientsMu.Unlock()
		return c, nil
	}
	h3ClientsMu.Unlock()

	clientsMu.Lock()
	cfg := append([]byte(nil), lastECHConfig...)
	clientsMu.Unlock()

	if len(cfg) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), dohTimeout)
		fetched, err := fetchECHConfig(ctx, shellDomain)
		cancel()
		if err != nil {
			return nil, err
		}
		cfg = fetched
		clientsMu.Lock()
		lastECHConfig = fetched
		clientsMu.Unlock()
	}

	h3ClientsMu.Lock()
	defer h3ClientsMu.Unlock()
	if c, ok := h3Clients[cacheKey]; ok {
		return c, nil
	}
	c := newECHHTTP3Client(cfg, mode, force)
	h3Clients[cacheKey] = c
	return c, nil
}

const echHTTP3HeaderTimeout = 30 * time.Second

type cancelOnCloseReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnCloseReadCloser) Close() error {
	err := c.ReadCloser.Close()
	if c.cancel != nil {
		c.cancel()
	}
	return err
}

// doECHHTTP3 仅作为 ECH 通道在 HTTP/2 失败时的备选方案调用。
// 若调用方未设置 ctx deadline，仅对"等待首个响应头"阶段施加 30s 上限（拿到响应头后立即 Stop 定时器），
// 既覆盖"建连后不回包"的挂死场景，又绝不截断长流式响应或大文件下载。
func doECHHTTP3(req *http.Request, ipMode string) (*http.Response, error) {
	c, err := getECHHTTP3Client(ipMode, req != nil && allowBadCert(req.Context()))
	if err != nil {
		return nil, err
	}
	var (
		cancel context.CancelFunc
		timer  *time.Timer
	)
	if _, hasDeadline := req.Context().Deadline(); !hasDeadline {
		var ctx context.Context
		ctx, cancel = context.WithCancel(req.Context())
		timer = time.AfterFunc(echHTTP3HeaderTimeout, cancel)
		req = req.Clone(ctx)
	}
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	resp, err := c.Do(req)
	if timer != nil {
		timer.Stop()
	}
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return nil, err
	}
	if cancel != nil && resp != nil && resp.Body != nil {
		resp.Body = &cancelOnCloseReadCloser{ReadCloser: resp.Body, cancel: cancel}
	} else if cancel != nil {
		cancel()
	}
	return resp, nil
}

// QUICDo 使用 QUIC（HTTP/3 + ECH）作为独立传输通道发起请求，
// 与 direct / fragment / sni-front / sni-none / ech-cf / ech-self 平行。
func QUICDo(req *http.Request, ipMode ...string) (*http.Response, error) {
	mode := ""
	if len(ipMode) > 0 {
		mode = ipMode[0]
	}
	return doECHHTTP3(req, mode)
}
