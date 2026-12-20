package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ReleasePublicKeyHex 是用于校验 checksums.txt.sig 的 32 字节 Ed25519 公钥（64 位 hex）。
// 留空时跳过签名校验（仅做 SHA-256 校验，兼容未配置签名私钥的构建）；
// 发版构建时可通过 -ldflags "-X main.ReleasePublicKeyHex=<hex>" 注入。
var ReleasePublicKeyHex = ""

// VerifyChecksumsSignature 使用 Ed25519 公钥校验 checksums.txt 的签名。
// rawSig 支持 64 字节原始签名或标准/URL Base64 编码文本（自动忽略首尾空白）。
func VerifyChecksumsSignature(pubKeyHex string, rawChecksums, rawSig []byte) error {
	pubHex := strings.TrimSpace(pubKeyHex)
	if pubHex == "" {
		return nil
	}
	pubKey, err := hex.DecodeString(pubHex)
	if err != nil || len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid release public key")
	}

	sig := rawSig
	if len(sig) != ed25519.SignatureSize {
		trimmed := string(bytes.TrimSpace(rawSig))
		decoded, decErr := base64.StdEncoding.DecodeString(trimmed)
		if decErr != nil || len(decoded) != ed25519.SignatureSize {
			decoded, decErr = base64.RawStdEncoding.DecodeString(trimmed)
		}
		if decErr != nil || len(decoded) != ed25519.SignatureSize {
			return errors.New("invalid checksums signature format")
		}
		sig = decoded
	}

	if !ed25519.Verify(ed25519.PublicKey(pubKey), rawChecksums, sig) {
		return errors.New("checksums signature verification failed")
	}
	return nil
}
