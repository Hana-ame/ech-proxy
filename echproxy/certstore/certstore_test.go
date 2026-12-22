package certstore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestCertGroupingDomainAndMultiLevelWildcardVerify(t *testing.T) {
	cases := []struct {
		host      string
		wantGroup string
	}{
		{"pixiv.net", "pixiv.net"},
		{"www.pixiv.net", "pixiv.net"},
		{"accounts.pixiv.net", "pixiv.net"},
		{"api.sec.pixiv.net", "sec.pixiv.net"},
		{"a.b.c.pixiv.net", "b.c.pixiv.net"},
		{"dlsite.co.jp", "dlsite.co.jp"},
		{"www.dlsite.co.jp", "dlsite.co.jp"},
		{"img.dlsite.co.jp", "dlsite.co.jp"},
		{"sub.img.dlsite.co.jp", "img.dlsite.co.jp"},
	}
	for _, tc := range cases {
		if got := certGroupingDomain(tc.host); got != tc.wantGroup {
			t.Errorf("certGroupingDomain(%q) = %q, want %q", tc.host, got, tc.wantGroup)
		}
	}

	dataDir := t.TempDir()
	st, err := NewStore(dataDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	caPEM, err := st.CAPEM()
	if err != nil || len(caPEM) == 0 {
		t.Fatalf("CAPEM failed: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CAPEM")
	}

	// 验证所有层级的域名签发出的证书都能通过标准库 x509.VerifyHostname + 信任链校验，
	// 且本地 CA 叶子证书完全存储于 <dataDir>/ca/leaves/ 下，绝不触碰 certs/ 路径（certs/ 路径完全只与 8443 方案相关）。
	for _, tc := range cases {
		tlsCert, err := st.CertificateFor(tc.host)
		if err != nil {
			t.Fatalf("CertificateFor(%q) failed: %v", tc.host, err)
		}
		if len(tlsCert.Certificate) < 2 {
			t.Fatalf("CertificateFor(%q) chain length = %d, want >= 2", tc.host, len(tlsCert.Certificate))
		}
		leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			t.Fatalf("ParseCertificate(%q): %v", tc.host, err)
		}
		if err := leaf.VerifyHostname(tc.host); err != nil {
			t.Errorf("leaf certificate for %q failed VerifyHostname: %v (DNSNames=%v)", tc.host, err, leaf.DNSNames)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName: tc.host,
			Roots:   roots,
		}); err != nil {
			t.Errorf("leaf certificate for %q failed full chain Verify: %v", tc.host, err)
		}
	}

	if _, err := os.Stat(filepath.Join(dataDir, "certs")); !os.IsNotExist(err) {
		t.Errorf("local CA Store must not create or touch <dataDir>/certs (certs/ is strictly for 8443 scheme)")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "ca", "leaves")); err != nil {
		t.Errorf("expected local CA leaves under <dataDir>/ca/leaves, got err=%v", err)
	}
}

func TestCAHardeningAndExpiredLeafAutoRotation(t *testing.T) {
	dataDir := t.TempDir()
	st, err := NewStore(dataDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if !st.ca.Cert.MaxPathLenZero || st.ca.Cert.MaxPathLen != 0 {
		t.Fatalf("expected root CA MaxPathLen=0 & MaxPathLenZero=true, got MaxPathLen=%d MaxPathLenZero=%v",
			st.ca.Cert.MaxPathLen, st.ca.Cert.MaxPathLenZero)
	}
	if leafValidDuration > 398*24*time.Hour {
		t.Fatalf("leafValidDuration %v exceeds 398-day browser ceiling", leafValidDuration)
	}

	// 写入一张已过期叶子证书到磁盘缓存，验证 CertificateFor 自动重新签发有效证书
	domain := "rotate-test.example"
	dir := st.leafDir(domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	expTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		DNSNames:     []string{domain, "*." + domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, expTmpl, st.ca.Cert, &key.PublicKey, st.ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: st.ca.Cert.Raw})...,
	)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(filepath.Join(dir, leafCertFile), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, leafKeyFile), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	fresh, err := st.CertificateFor(domain)
	if err != nil {
		t.Fatalf("CertificateFor expired cached leaf failed: %v", err)
	}
	parsed, err := x509.ParseCertificate(fresh.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.NotAfter.After(time.Now().Add(300 * 24 * time.Hour)) {
		t.Fatalf("expected rotated fresh leaf cert, got NotAfter=%s", parsed.NotAfter)
	}
}

func TestConcurrentCertificateForSingleflightAndRaceSafety(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	hosts := []string{"a.example.com", "a.example.com", "b.example.org", "c.example.net", "b.example.org"}
	var wg sync.WaitGroup
	errs := make(chan error, len(hosts))
	for _, h := range hosts {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			if _, err := st.CertificateFor(host); err != nil {
				errs <- err
			}
		}(h)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent CertificateFor failed: %v", err)
	}
}

func TestLoadLeafSelfHealsOnMismatchedKeyPair(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	domain := "corrupt-leaf.example"
	if _, err := st.CertificateFor(domain); err != nil {
		t.Fatalf("initial CertificateFor: %v", err)
	}
	// 破坏磁盘上的私钥并清空内存缓存，模拟中途断电或旧备份密钥不匹配
	dir := st.leafDir(domain)
	badKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	badKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(badKey)})
	if err := os.WriteFile(filepath.Join(dir, leafKeyFile), badKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	delete(st.leaf, domain)
	st.mu.Unlock()

	healed, err := st.CertificateFor(domain)
	if err != nil {
		t.Fatalf("CertificateFor should self-heal mismatched leaf keypair, got err=%v", err)
	}
	if healed == nil || len(healed.Certificate) < 2 {
		t.Fatalf("expected valid re-issued leaf chain after self-heal")
	}
}

// TestCertSourceValidationRejectsInsecureURLs 验证 8443 门户的 cert_path/key_path
// 不允许明文 http:// 或未知 scheme（HTTPS / file:// / 本地路径仍然允许）。
func TestCertSourceValidationRejectsInsecureURLs(t *testing.T) {
	valid := []string{
		"https://proxy.moonchan.xyz/cert.pem?proxy_host=raw.githubusercontent.com",
		"file:///tmp/cert.pem",
		"/etc/ech-proxy/fullchain.cer",
		`C:\ech-proxy\fullchain.cer`,
	}
	for _, u := range valid {
		if err := validateCertSource(u, "cert_path"); err != nil {
			t.Errorf("validateCertSource(%q) unexpectedly rejected: %v", u, err)
		}
	}
	invalid := []string{
		"",
		"   ",
		"http://example.com/cert.pem",
		"HTTP://example.com/cert.pem",
		"ftp://example.com/cert.pem",
		"gopher://example.com/cert.pem",
	}
	for _, u := range invalid {
		if err := validateCertSource(u, "cert_path"); err == nil {
			t.Errorf("validateCertSource(%q) should be rejected", u)
		}
	}
	if _, err := LoadRemoteCert("http://example.com/fullchain.cer", "https://example.com/privkey.pem"); err == nil {
		t.Fatal("LoadRemoteCert must reject plaintext http:// cert_path")
	}
	if _, err := LoadRemoteCert("https://example.com/fullchain.cer", "http://example.com/privkey.pem"); err == nil {
		t.Fatal("LoadRemoteCert must reject plaintext http:// key_path")
	}
}
