// Package certstore 提供高内聚的 TLS 证书管理组件（供 PAC 方案、443 方案与 8443 方案按需复用）：
//   - 本地自签 CA + 动态通配符叶子证书签发（Store，供 PAC 方案与 443 方案共享复用，存储于 <dataDir>/ca/ 下，与 certs/ 完全解耦）；
//   - 公网真实证书加载（LoadRemoteCert，仅供 8443 门户方案使用，certs/ 路径完全与 8443 方案相关）。
package certstore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Hana-ame/ech-proxy/echproxy/config"
	"github.com/Hana-ame/ech-proxy/echproxy/netdial"
)

const (
	caCertName        = "ca.pem"
	caKeyName         = "ca.key"
	leavesSubDir      = "leaves"
	leafCertFile      = "fullchain.pem"
	leafKeyFile       = "privkey.pem"
	caValidDuration   = 10 * 365 * 24 * time.Hour
	leafValidDuration = 365 * 24 * time.Hour
	leafRenewMargin   = 7 * 24 * time.Hour
	leafSerialMax     = 1 << 62
)

var multiPartPublicSuffixes = map[string]bool{
	"co.jp": true, "ne.jp": true, "or.jp": true, "ac.jp": true, "go.jp": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"co.kr": true, "or.kr": true, "ne.kr": true,
	"com.tw": true, "org.tw": true, "edu.tw": true,
	"com.hk": true, "org.hk": true, "edu.hk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"com.sg": true, "com.my": true, "co.nz": true, "com.br": true,
}

// validateCertSource 校验证书/私钥来源 URL：仅允许 https://、file:// 与本地路径。
// 明文 http:// 或其他 scheme 一律拒绝：8443 门户方案会通过该来源加载证书与私钥，
// 明文通道可被中间人篡改并注入任意证书，等于把门户 TLS 身份交给网络攻击者。
func validateCertSource(raw, kind string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("missing %s in config", kind)
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") {
		return fmt.Errorf("%s must not use plaintext http:// (got %q)", kind, raw)
	}
	if i := strings.Index(s, "://"); i >= 0 {
		switch lower[:i] {
		case "https", "file":
			return nil
		default:
			return fmt.Errorf("%s unsupported scheme %q (only https://, file:// or a local path is allowed)", kind, lower[:i])
		}
	}
	return nil
}

// LoadRemoteCert 加载 8443 方案专属的公网真实证书（远端拉取失败时可静默回退至本地 certs/l.moonchan.xyz/）。
func LoadRemoteCert(certPath, keyPath string) (*tls.Certificate, error) {
	if err := validateCertSource(certPath, "cert_path"); err != nil {
		return nil, err
	}
	if err := validateCertSource(keyPath, "key_path"); err != nil {
		return nil, err
	}
	certPEM, err := netdial.FetchBytes(certPath)
	if err != nil {
		certPEM = readFallback8443File("fullchain.cer")
		if len(certPEM) == 0 {
			return nil, fmt.Errorf("fetch certificate: %w", err)
		}
	}
	keyPEM, err := netdial.FetchBytes(keyPath)
	if err != nil {
		keyPEM = readFallback8443File("privkey.pem")
		if len(keyPEM) == 0 {
			return nil, fmt.Errorf("fetch key: %w", err)
		}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse certificate key pair: %w", err)
	}
	return &cert, nil
}

func readFallback8443File(name string) []byte {
	for _, cand := range []string{
		filepath.Join("certs", "l.moonchan.xyz", name),
		filepath.Join("..", "certs", "l.moonchan.xyz", name),
	} {
		if b, err := os.ReadFile(cand); err == nil && len(b) > 0 {
			return b
		}
	}
	return nil
}

type CA struct {
	Cert     *x509.Certificate
	Key      *rsa.PrivateKey
	CertPath string
	KeyPath  string
}

type leafGenCall struct {
	done chan struct{}
	cert *tls.Certificate
	err  error
}

type Store struct {
	mu         sync.Mutex
	DataDir    string
	ca         *CA
	portalCert *tls.Certificate
	leaf       map[string]*tls.Certificate
	inflight   map[string]*leafGenCall
	crlBaseURL string
	// crlPEM / crlExpiry 缓存已签发的空吊销列表。
	// 原先每次 /crl 请求都持 st.mu 现场做一次 RSA-2048 签名，而同一把锁也保护证书签发，
	// 并发拉取 CRL 会把所有 TLS 握手的 GetCertificate 一起堵死。
	crlPEM    []byte
	crlExpiry time.Time
}

func (st *Store) SetPortalCert(cert *tls.Certificate) {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.portalCert = cert
	st.mu.Unlock()
}

func (st *Store) PortalCert() *tls.Certificate {
	if st == nil {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.portalCert
}

// SetCRLBaseURL 设置叶子证书 CRL Distribution Points 的基地址（不含 /crl 后缀）。
// 由服务端在绑定监听端口后调用，确保生成的叶子证书携带可被客户端访问的吊销列表地址，
// 从而避免 Windows schannel 因缺少 CRL 吊销信息而返回 CERT_TRUST_REVOCATION_STATUS_UNKNOWN。
func (st *Store) SetCRLBaseURL(baseURL string) {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.crlBaseURL = baseURL
	st.mu.Unlock()
}

// Stats 返回证书存储模块的概况指标（是否已载入根 CA、根 CA 路径及内存缓存的叶子证书数量）。
func (st *Store) Stats() (hasCA bool, caPath string, leafCount int) {
	if st == nil {
		return false, "", 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	hasCA = st.ca != nil && st.ca.Cert != nil
	if st.ca != nil {
		caPath = st.ca.CertPath
	}
	leafCount = len(st.leaf)
	return
}

func DefaultDataDir() (string, error) {
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	// 兼容旧版本便携目录：若程序同目录已存在历史 ca/ca.pem，继续沿用以免已安装根证书失效；
	// 全新安装一律将 CA 私钥落盘到系统当前用户配置目录（如 %APPDATA%\ech-proxy），
	// 避免随程序目录被打包/分享而泄露私钥，同时受益于操作系统用户目录 ACL 隔离。
	if exeDir != "" {
		if _, err := os.Stat(filepath.Join(exeDir, "ca", caCertName)); err == nil && canWrite(exeDir) {
			return exeDir, nil
		}
	}
	base, err := os.UserConfigDir()
	if err == nil && base != "" {
		return filepath.Join(base, "ech-proxy"), nil
	}
	if exeDir != "" && canWrite(exeDir) {
		return exeDir, nil
	}
	if err != nil {
		return "", fmt.Errorf("cannot determine user config dir: %w", err)
	}
	return "", errors.New("cannot determine user config dir: empty path")
}

func canWrite(dir string) bool {
	if dir == "" {
		return false
	}
	probe, err := os.CreateTemp(dir, ".ech-proxy-write-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	_ = probe.Close()
	return os.Remove(name) == nil
}

func NewStore(dataDir string) (*Store, error) {
	if dataDir == "" {
		return nil, errors.New("certstore: empty data dir")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("certstore: create data dir %s: %w", dataDir, err)
	}

	st := &Store{
		DataDir:  dataDir,
		leaf:     make(map[string]*tls.Certificate),
		inflight: make(map[string]*leafGenCall),
	}
	caPath := filepath.Join(dataDir, "ca", caCertName)
	keyPath := filepath.Join(dataDir, "ca", caKeyName)

	if ca, err := loadCA(caPath, keyPath); err == nil {
		st.ca = ca
		log.Printf("CA loaded: %s (valid until %s)", ca.Cert.Subject.CommonName, ca.Cert.NotAfter.Format("2006-01-02"))
		return st, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("certstore: cannot load CA from %s and will not overwrite it: %w", caPath, err)
	}

	ca, err := generateCA()
	if err != nil {
		return nil, err
	}
	if err := persistCA(ca, caPath, keyPath); err != nil {
		return nil, err
	}
	st.ca = ca
	log.Printf("CA generated: %s (valid until %s) -> %s", ca.Cert.Subject.CommonName, ca.Cert.NotAfter.Format("2006-01-02"), caPath)
	return st, nil
}

func (st *Store) CAPath() string {
	return filepath.Join(st.DataDir, "ca", caCertName)
}

func (st *Store) CAPEM() ([]byte, error) {
	if st == nil || st.ca == nil || st.ca.Cert == nil {
		return nil, errors.New("certstore: CA not initialized")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: st.ca.Cert.Raw}), nil
}

func (st *Store) CAValidUntil() time.Time {
	if st == nil || st.ca == nil {
		return time.Time{}
	}
	return st.ca.Cert.NotAfter
}

// CRL 生成并返回一份由本地 CA 签名、不含任何吊销条目的空 CRL（PEM 编码）。
// 由于 ech-proxy 从不主动吊销叶子证书，空 CRL 即表示"无一被吊销"，
// 供客户端（如 Windows schannel）在证书校验时经 CRL Distribution Points 拉取。
func (st *Store) CRL() ([]byte, error) {
	if st == nil || st.ca == nil || st.ca.Cert == nil || st.ca.Key == nil {
		return nil, errors.New("certstore: CA not initialized")
	}
	now := time.Now()

	// 先尝试命中缓存。CRL 是一份「空吊销列表」，内容只随签名时间变化，
	// 客户端按 NextUpdate 决定何时重取，没必要每次请求都重新做一次 RSA 签名。
	st.mu.Lock()
	if len(st.crlPEM) > 0 && now.Before(st.crlExpiry) {
		cached := st.crlPEM
		st.mu.Unlock()
		return cached, nil
	}
	caCert, caKey := st.ca.Cert, st.ca.Key
	st.mu.Unlock()

	// 签名在锁外完成：这是 RSA-2048 的纯 CPU 操作，放在锁内会让并发的 /crl
	// 请求把证书签发（同一把 st.mu）整体串行化，握手直接卡住。
	tmpl := &x509.RevocationList{
		Number:     big.NewInt(now.Unix()),
		ThisUpdate: now,
		NextUpdate: now.Add(30 * 24 * time.Hour),
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, caCert, caKey)
	if err != nil {
		return nil, err
	}
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})

	st.mu.Lock()
	st.crlPEM = crlPEM
	// 缓存 12 小时，远小于 NextUpdate（30 天）：客户端任何时刻取到的 CRL
	// 离过期都还有半个多月，同时把签名次数从「每请求一次」降到每天两次。
	st.crlExpiry = now.Add(12 * time.Hour)
	st.mu.Unlock()
	return crlPEM, nil
}

func (st *Store) TLSConfig(portalCert *tls.Certificate) *tls.Config {
	if st != nil && portalCert != nil {
		st.SetPortalCert(portalCert)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni := netdial.CleanHost(hello.ServerName)
			pc := portalCert
			if st != nil && pc == nil {
				st.mu.Lock()
				pc = st.portalCert
				st.mu.Unlock()
			}
			if (sni == "" || config.IsPortalDomain(sni)) && pc != nil {
				return pc, nil
			}
			if st != nil && sni != "" {
				return st.CertificateFor(sni)
			}
			if pc != nil {
				return pc, nil
			}
			return nil, errors.New("no TLS certificate available")
		},
	}
}

func (st *Store) CertificateFor(host string) (cert *tls.Certificate, err error) {
	host = netdial.CleanHost(host)
	if host == "" {
		return nil, errors.New("certstore: empty host")
	}
	if net.ParseIP(host) != nil {
		return nil, fmt.Errorf("certstore: refusing to issue certificate for IP (%s)", host)
	}

	key := certGroupingDomain(host)

	st.mu.Lock()
	if c, ok := st.leaf[key]; ok && !leafNeedsRenewal(c) {
		st.mu.Unlock()
		return c, nil
	}
	if call, waiting := st.inflight[key]; waiting {
		st.mu.Unlock()
		<-call.done
		return call.cert, call.err
	}
	call := &leafGenCall{done: make(chan struct{})}
	if st.inflight == nil {
		st.inflight = make(map[string]*leafGenCall)
	}
	st.inflight[key] = call
	ca := st.ca
	crlBaseURL := st.crlBaseURL
	st.mu.Unlock()

	// 磁盘读取与 RSA-2048 密钥生成完全在锁外执行，避免并发 HTTPS 握手全局串行排队；
	// 同域名并发请求由 st.inflight[key] 合并去重；defer 确保即使 panic 也能唤醒等待者并清理 inflight。
	defer func() {
		if r := recover(); r != nil {
			cert = nil
			err = fmt.Errorf("certstore: panic issuing leaf for %s: %v", key, r)
		}
		st.mu.Lock()
		if err == nil && cert != nil {
			st.leaf[key] = cert
		}
		delete(st.inflight, key)
		call.cert, call.err = cert, err
		close(call.done)
		st.mu.Unlock()
	}()

	if leaf, lerr := st.loadLeaf(key, ca, crlBaseURL); lerr == nil {
		cert = leaf
	} else if !os.IsNotExist(lerr) {
		err = fmt.Errorf("certstore: cannot load leaf for %s: %w", key, lerr)
	} else {
		cert, err = st.issueLeafWithCA(key, ca, crlBaseURL)
	}
	return cert, err
}

func certGroupingDomain(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	if len(labels) == 3 && multiPartPublicSuffixes[labels[1]+"."+labels[2]] {
		return host
	}
	return strings.Join(labels[1:], ".")
}

func (st *Store) leafDir(domain string) string {
	return filepath.Join(st.DataDir, "ca", leavesSubDir, sanitizeDomain(domain))
}

// loadLeaf 读取磁盘缓存的叶子证书并校验其仍然可用。
// ca 与 crlBaseURL 由调用方在持锁状态下取好快照传入：本函数在锁外执行（磁盘 IO + 解析），
// 直接读 st.ca / st.crlBaseURL 会与 SetCRLBaseURL 构成数据竞态。
func (st *Store) loadLeaf(domain string, ca *CA, crlBaseURL string) (*tls.Certificate, error) {
	dir := st.leafDir(domain)
	certPEM, err := os.ReadFile(filepath.Join(dir, leafCertFile))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, leafKeyFile))
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// 证书与私钥不匹配或文件损坏时视为需要重新签发，避免该域名永久失败
		return nil, os.ErrNotExist
	}
	if len(cert.Certificate) > 0 {
		parsed, perr := x509.ParseCertificate(cert.Certificate[0])
		if perr != nil {
			return nil, os.ErrNotExist
		}
		cert.Leaf = parsed
	}
	// 缓存的叶子证书必须仍由当前 CA 签发。CA 被重建（用户清了 ca/ 目录、换了机器、
	// 或 dataDir 迁移）后，磁盘上的 ca/leaves/ 还是旧 CA 签的证书，而代理会一直下发它，
	// 浏览器侧表现为「所有 HTTPS 站握手失败」，并且要等叶子证书自然过期（最长 358 天）才恢复。
	// 这里检出后返回 os.ErrNotExist，交给上层自动重签。
	if ca != nil && ca.Cert != nil && cert.Leaf != nil {
		if err := cert.Leaf.CheckSignatureFrom(ca.Cert); err != nil {
			return nil, os.ErrNotExist
		}
	}
	// 端口切换后旧叶子证书里固化的 CRL Distribution Points 会指向已失效的地址，
	// Windows schannel 的吊销校验会因此报错。地址不一致即视为需要重签。
	if crlBaseURL != "" && cert.Leaf != nil {
		expected := crlBaseURL + "/crl"
		if len(cert.Leaf.CRLDistributionPoints) == 0 || cert.Leaf.CRLDistributionPoints[0] != expected {
			return nil, os.ErrNotExist
		}
	}
	if leafNeedsRenewal(&cert) {
		return nil, os.ErrNotExist
	}
	return &cert, nil
}

func leafNeedsRenewal(cert *tls.Certificate) bool {
	if cert == nil || len(cert.Certificate) == 0 {
		return true
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return true
		}
		cert.Leaf = leaf
	}
	now := time.Now()
	return now.Before(leaf.NotBefore) || now.After(leaf.NotAfter.Add(-leafRenewMargin))
}

func (st *Store) issueLeafWithCA(domain string, ca *CA, crlBaseURL string) (*tls.Certificate, error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, errors.New("certstore: CA not initialized")
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(leafSerialMax))
	if err != nil {
		return nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	sans := []string{domain}
	if strings.Contains(domain, ".") {
		sans = append(sans, "*."+domain)
	}
	skid := sha1.Sum(x509.MarshalPKCS1PublicKey(&key.PublicKey))

	var crlPoints []string
	if crlBaseURL != "" {
		crlPoints = []string{crlBaseURL + "/crl"}
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: domain, Organization: []string{"ech-proxy local CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(leafValidDuration),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          skid[:],
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
		DNSNames:              sans,
		CRLDistributionPoints: crlPoints,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	dir := st.leafDir(domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var fullchainPEM strings.Builder
	fullchainPEM.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	fullchainPEM.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	// 先写私钥再写证书链，且 loadLeaf 对不匹配密钥对自动重签，确保中断落盘安全自愈
	if err := writeFileAtomic(filepath.Join(dir, leafKeyFile), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(dir, leafCertFile), []byte(fullchainPEM.String()), 0o600); err != nil {
		return nil, err
	}
	tlsCert, err := tls.X509KeyPair([]byte(fullchainPEM.String()), keyPEM)
	if err != nil {
		return nil, err
	}
	if parsed, perr := x509.ParseCertificate(certDER); perr == nil {
		tlsCert.Leaf = parsed
	}
	return &tlsCert, nil
}

func loadCA(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cBlock, rest := pem.Decode(certPEM)
	if cBlock == nil || len(rest) > 0 {
		return nil, fmt.Errorf("malformed CA cert %s", certPath)
	}
	caCert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, err
	}
	kBlock, rest := pem.Decode(keyPEM)
	if kBlock == nil || len(rest) > 0 {
		return nil, fmt.Errorf("malformed CA key %s", keyPath)
	}
	caKey, err := x509.ParsePKCS1PrivateKey(kBlock.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := caCert.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&caKey.PublicKey) {
		return nil, errors.New("CA key does not match CA certificate")
	}
	return &CA{Cert: caCert, Key: caKey, CertPath: certPath, KeyPath: keyPath}, nil
}

func generateCA() (*CA, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(leafSerialMax))
	if err != nil {
		return nil, err
	}
	skid := sha1.Sum(x509.MarshalPKCS1PublicKey(&key.PublicKey))

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ech-proxy local CA", Organization: []string{"ech-proxy"}, Country: []string{"US"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(caValidDuration),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          skid[:],
		AuthorityKeyId:        skid[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: parsed, Key: key}, nil
}

func persistCA(ca *CA, certPath, keyPath string) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
	if err := writeFileAtomic(certPath, certPEM, 0o600); err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(ca.Key)})
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	ca.CertPath, ca.KeyPath = certPath, keyPath
	return nil
}

func sanitizeDomain(s string) string {
	var out strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			out.WriteRune(r)
		} else {
			out.WriteRune('_')
		}
	}
	if out.Len() == 0 {
		return "host"
	}
	return out.String()
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

type tlsAlertFilterWriter struct {
	mu       sync.Mutex
	caPath   string
	lastHint time.Time
}

func (w *tlsAlertFilterWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "tls handshake error") &&
		(strings.Contains(lower, "unknown certificate") || strings.Contains(lower, "bad certificate") || strings.Contains(lower, "certificate unknown")) {
		w.mu.Lock()
		now := time.Now()
		shouldPrint := now.Sub(w.lastHint) >= 30*time.Second
		if shouldPrint {
			w.lastHint = now
		}
		w.mu.Unlock()
		if shouldPrint {
			log.Printf("[TLS CA Hint] Client rejected local CA certificate (%s). Please trust %q in your OS/Browser.", msg, w.caPath)
		}
		return len(p), nil
	}
	if strings.Contains(lower, "tls handshake error") && strings.HasSuffix(lower, ": eof") {
		return len(p), nil
	}
	log.Print(msg)
	return len(p), nil
}

func NewTLSAlertFilterLogger(caPath string) *log.Logger {
	return log.New(&tlsAlertFilterWriter{caPath: caPath}, "", 0)
}
