package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

func writeTestPublicKey(t *testing.T, directory, name string) string {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encodedKey}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunCreatesAndVerifiesIndependentUpdateRoot(t *testing.T) {
	directory := t.TempDir()
	primaryPath := writeTestPublicKey(t, directory, "update-primary.pem")
	secondaryPath := writeTestPublicKey(t, directory, "update-secondary.pem")
	rootPath := filepath.Join(directory, "update-root.txt")
	var stderr bytes.Buffer
	if err := run([]string{
		"-threshold", "2", "-key", "update-2026=" + primaryPath, "-key", "update-2026-b=" + secondaryPath,
		"-origin", "https://updates.printerms.com", "-out", rootPath,
	}, &bytes.Buffer{}, &stderr); err != nil {
		t.Fatalf("run(create) error = %v, stderr = %s", err, stderr.String())
	}
	raw, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentupdate.ParseTrustRoot(strings.TrimSpace(string(raw))); err != nil {
		t.Fatalf("ParseTrustRoot() error = %v", err)
	}
	if err := run([]string{"-verify", strings.TrimSpace(string(raw))}, &bytes.Buffer{}, &stderr); err != nil {
		t.Fatalf("run(verify) error = %v", err)
	}
	if err := run([]string{"-verify", strings.TrimSpace(string(raw)), "-origin", "https://updates.printerms.com"}, &bytes.Buffer{}, &stderr); err == nil {
		t.Fatal("run() accepted -verify with generation flags")
	}
}

func TestRunRefusesThresholdBelowTwo(t *testing.T) {
	directory := t.TempDir()
	primaryPath := writeTestPublicKey(t, directory, "update-primary.pem")
	secondaryPath := writeTestPublicKey(t, directory, "update-secondary.pem")
	for _, threshold := range []string{"1", "0", "-1"} {
		for name, keys := range map[string][]string{
			"one key":  {"-key", "update-2026=" + primaryPath},
			"two keys": {"-key", "update-2026=" + primaryPath, "-key", "update-2026-b=" + secondaryPath},
		} {
			t.Run("threshold "+threshold+" "+name, func(t *testing.T) {
				rootPath := filepath.Join(t.TempDir(), "update-root.txt")
				arguments := append([]string{"-threshold", threshold}, keys...)
				arguments = append(arguments, "-origin", "https://updates.printerms.com", "-out", rootPath)
				var stderr bytes.Buffer
				if err := run(arguments, &bytes.Buffer{}, &stderr); err == nil {
					t.Fatal("run() created a trust root with a threshold below 2")
				}
				if _, err := os.Stat(rootPath); err == nil {
					t.Fatal("run() wrote a trust root file despite the refused threshold")
				}
			})
		}
	}
}

func TestRunVerifyRefusesThresholdOneRoot(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type rootKey struct {
		ID              string `json:"id"`
		PublicKeyBase64 string `json:"public_key_base64"`
	}
	document := struct {
		SchemaVersion  int       `json:"schema_version"`
		Threshold      int       `json:"threshold"`
		Keys           []rootKey `json:"keys"`
		AllowedOrigins []string  `json:"allowed_origins"`
	}{
		SchemaVersion: agentupdate.RootSchemaVersion, Threshold: 1,
		Keys: []rootKey{
			{ID: "update-1", PublicKeyBase64: base64.StdEncoding.EncodeToString(publicKey)},
			{ID: "update-2", PublicKeyBase64: base64.StdEncoding.EncodeToString(secondKey)},
		},
		AllowedOrigins: []string{"https://updates.printerms.com"},
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-verify", base64.StdEncoding.EncodeToString(raw)}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("run(-verify) accepted a threshold-1 trust root; the release gate would let it through")
	}
	document.Threshold = 2
	raw, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-verify", base64.StdEncoding.EncodeToString(raw)}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("run(-verify) rejected the threshold-2 control root: %v", err)
	}
}
