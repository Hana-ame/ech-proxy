package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyChecksumsSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubHex := hex.EncodeToString(pub)
	payload := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  ech-proxy.exe\n")
	rawSig := ed25519.Sign(priv, payload)
	b64Sig := []byte(base64.StdEncoding.EncodeToString(rawSig) + "\n")

	if err := VerifyChecksumsSignature(pubHex, payload, rawSig); err != nil {
		t.Fatalf("raw signature should pass: %v", err)
	}
	if err := VerifyChecksumsSignature(pubHex, payload, b64Sig); err != nil {
		t.Fatalf("base64 signature should pass: %v", err)
	}
	if err := VerifyChecksumsSignature(pubHex, append(payload, 'x'), rawSig); err == nil {
		t.Fatalf("tampered payload must fail verification")
	}

	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifyChecksumsSignature(hex.EncodeToString(otherPub), payload, rawSig); err == nil {
		t.Fatalf("wrong public key must fail verification")
	}
	if err := VerifyChecksumsSignature("", payload, nil); err != nil {
		t.Fatalf("empty pubKeyHex should skip verification, got %v", err)
	}
}

func TestUpdaterRejectsTamperedSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpExe := filepath.Join(t.TempDir(), "ech-proxy.exe")
	if err := os.WriteFile(tmpExe, []byte("current-bin"), 0644); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	validChecksums := []byte("0000000000000000000000000000000000000000000000000000000000000000  ech-proxy-windows-amd64.exe\n")
	tamperedChecksums := []byte("1111111111111111111111111111111111111111111111111111111111111111  ech-proxy-windows-amd64.exe\n")
	sig := ed25519.Sign(priv, validChecksums)

	u := NewUpdater(UpdaterOptions{
		ExePath:             tmpExe,
		GOOS:                "windows",
		GOARCH:              "amd64",
		ChecksumsURL:        "https://example.com/checksums.txt",
		DownloadBaseURL:     "https://example.com",
		ReleasePublicKeyHex: hex.EncodeToString(pub),
		FetchFn: func(url string) ([]byte, error) {
			switch url {
			case "https://example.com/checksums.txt":
				return tamperedChecksums, nil
			case "https://example.com/checksums.txt.sig":
				return sig, nil
			default:
				return nil, errors.New("unexpected fetch: " + url)
			}
		},
	})

	if staged, err := u.CheckAndDownloadOnce(); err == nil || staged {
		t.Fatalf("expected signature failure, got staged=%v err=%v", staged, err)
	}
}
