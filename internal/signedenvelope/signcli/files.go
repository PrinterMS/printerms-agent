package signcli

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

const (
	maxKeyFileBytes           = 16 << 10
	maxTrustRootBytes         = 64 << 10
	maxDetachedSignatureBytes = 8 << 10
)

type repeatedFlag []string

func (values *repeatedFlag) String() string { return strings.Join(*values, ",") }

func (values *repeatedFlag) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func parseFileSpecification(value, option, examplePath string) (string, string, error) {
	keyID, path, found := strings.Cut(value, "=")
	if !found || strings.TrimSpace(keyID) == "" || strings.TrimSpace(path) == "" {
		return "", "", fmt.Errorf("invalid %s %q; want key-id=%s", option, value, examplePath)
	}
	return strings.TrimSpace(keyID), strings.TrimSpace(path), nil
}

func loadPrivateKey(path string) (ed25519.PrivateKey, *mldsa.PrivateKey, error) {
	raw, err := readRegularFile(path, maxKeyFileBytes, true)
	if err != nil {
		return nil, nil, err
	}
	block, rest := pem.Decode(raw)
	if block == nil || strings.TrimSpace(string(rest)) != "" || block.Type != "PRIVATE KEY" {
		return nil, nil, errors.New("key must contain exactly one unencrypted PKCS#8 PRIVATE KEY PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse PKCS#8: %w", err)
	}
	switch privateKey := parsed.(type) {
	case ed25519.PrivateKey:
		if len(privateKey) == ed25519.PrivateKeySize {
			return append(ed25519.PrivateKey(nil), privateKey...), nil, nil
		}
	case *mldsa.PrivateKey:
		if privateKey.PublicKey().Parameters() == mldsa.MLDSA65() {
			return nil, privateKey, nil
		}
	}
	return nil, nil, errors.New("private key is neither Ed25519 nor ML-DSA-65")
}

// ADR-0060
func loadPublicKey(path string) (ed25519.PublicKey, *mldsa.PublicKey, error) {
	raw, err := readRegularFile(path, maxKeyFileBytes, false)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) == mldsa.MLDSA65PublicKeySize {
		publicKey, rawErr := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if rawErr != nil {
			return nil, nil, fmt.Errorf("parse raw ML-DSA-65 public key: %w", rawErr)
		}
		return nil, publicKey, nil
	}
	block, rest := pem.Decode(raw)
	if block == nil || strings.TrimSpace(string(rest)) != "" || block.Type != "PUBLIC KEY" {
		return nil, nil, errors.New("key must contain exactly one PKIX PUBLIC KEY PEM block or a raw ML-DSA-65 public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse PKIX: %w", err)
	}
	switch publicKey := parsed.(type) {
	case ed25519.PublicKey:
		if len(publicKey) == ed25519.PublicKeySize {
			return append(ed25519.PublicKey(nil), publicKey...), nil, nil
		}
	case *mldsa.PublicKey:
		if publicKey.Parameters() == mldsa.MLDSA65() {
			return nil, publicKey, nil
		}
	}
	return nil, nil, errors.New("public key is neither Ed25519 nor ML-DSA-65")
}

func readRegularFile(path string, maximum int64, private bool) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}
	if private && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("private key permissions %o expose it to group or other users; want 600", info.Mode().Perm())
	}
	if info.Size() > maximum {
		return nil, fmt.Errorf("file exceeds %d bytes", maximum)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maximum {
		return nil, fmt.Errorf("file exceeds %d bytes", maximum)
	}
	return raw, nil
}

func writeNewFile(path string, contents []byte, mode os.FileMode) (err error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(path)
		}
	}()
	if _, err = file.Write(contents); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	complete = true
	return nil
}
