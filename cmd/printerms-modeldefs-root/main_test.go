package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

func TestRunBuildsAndVerifiesTrustRoot(t *testing.T) {
	directory := t.TempDir()
	keyOne := writeTestPublicKey(t, directory, "one.pem")
	keyTwo := writeTestPublicKey(t, directory, "two.pem")
	var output bytes.Buffer

	buildErr := run([]string{"-threshold", "2", "-key", "key-1=" + keyOne, "-key", "key-2=" + keyTwo}, &output, &bytes.Buffer{})
	encoded := strings.TrimSpace(output.String())
	verifyErr := run([]string{"-verify", encoded}, &bytes.Buffer{}, &bytes.Buffer{})
	_, parseErr := modeldefs.ParseTrustRoot(encoded)

	if buildErr != nil || verifyErr != nil || parseErr != nil {
		t.Fatalf("root errors: build=%v verify=%v parse=%v", buildErr, verifyErr, parseErr)
	}
}

func TestRunRejectsSingleSignatureThresholdAndDuplicatePublicKey(t *testing.T) {
	directory := t.TempDir()
	keyOne := writeTestPublicKey(t, directory, "one.pem")
	keyTwo := writeTestPublicKey(t, directory, "two.pem")

	thresholdErr := run([]string{"-threshold", "1", "-key", "key-1=" + keyOne, "-key", "key-2=" + keyTwo}, &bytes.Buffer{}, &bytes.Buffer{})
	duplicateErr := run([]string{"-threshold", "2", "-key", "key-1=" + keyOne, "-key", "key-2=" + keyOne}, &bytes.Buffer{}, &bytes.Buffer{})

	if thresholdErr == nil || !strings.Contains(thresholdErr.Error(), "below the minimum of 2") {
		t.Fatalf("run(-threshold 1) error = %v", thresholdErr)
	}
	if duplicateErr == nil || !strings.Contains(duplicateErr.Error(), "share one public key") {
		t.Fatalf("run(duplicate public key) error = %v", duplicateErr)
	}
}

func writeTestPublicKey(t *testing.T, directory, name string) string {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() error = %v", err)
	}
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	return path
}
