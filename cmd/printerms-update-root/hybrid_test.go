package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

func writeMLDSAPublicKey(t *testing.T, directory, name string, raw bool) string {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	contents := key.PublicKey().Bytes()
	if !raw {
		der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		contents = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunCreatesHybridRootFromPEMAndRawNISTKeys(t *testing.T) {
	directory := t.TempDir()
	rootPath := filepath.Join(directory, "hybrid-root.txt")
	var stderr bytes.Buffer

	err := run([]string{
		"-threshold", "2",
		"-key", "release-c-2026=" + writeTestPublicKey(t, directory, "c-ed.pem"),
		"-key", "release-c-2026=" + writeMLDSAPublicKey(t, directory, "c-ml.pem", false),
		"-key", "release-d-2026=" + writeTestPublicKey(t, directory, "d-ed.pem"),
		"-key", "release-d-2026=" + writeMLDSAPublicKey(t, directory, "d-ml.pub", true),
		"-origin", "https://agent.printerms.com", "-out", rootPath,
	}, &bytes.Buffer{}, &stderr)

	if err != nil {
		t.Fatalf("run(hybrid) error = %v, stderr = %s", err, stderr.String())
	}
	raw, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	root, err := agentupdate.ParseTrustRoot(strings.TrimSpace(string(raw)))
	if err != nil || !root.Hybrid() {
		t.Fatalf("ParseTrustRoot() hybrid = %v, error = %v", root.Hybrid(), err)
	}
}

func TestRunRefusesHybridRootWithAnIDMissingItsMLDSAKey(t *testing.T) {
	directory := t.TempDir()
	var stderr bytes.Buffer

	err := run([]string{
		"-threshold", "2",
		"-key", "release-c-2026=" + writeTestPublicKey(t, directory, "c-ed.pem"),
		"-key", "release-c-2026=" + writeMLDSAPublicKey(t, directory, "c-ml.pem", false),
		"-key", "release-d-2026=" + writeTestPublicKey(t, directory, "d-ed.pem"),
		"-origin", "https://agent.printerms.com", "-out", filepath.Join(directory, "root.txt"),
	}, &bytes.Buffer{}, &stderr)

	if err == nil {
		t.Fatal("run() accepted a hybrid root where release-d-2026 has no ML-DSA-65 key")
	}
}
