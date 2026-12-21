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
	"time"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

func TestRunSignsValidBundleAndRefusesOverwrite(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	secondPublic, secondPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	now := time.Now().UTC()
	payload, err := json.Marshal(modeldefs.Bundle{
		SchemaVersion: modeldefs.BundleSchemaVersion,
		Sequence:      1,
		Version:       "cli-test-v1",
		IssuedAt:      now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:     now.Add(time.Hour).Format(time.RFC3339),
		Definitions:   []modeldefs.Definition{},
	})
	if err != nil {
		t.Fatalf("Marshal(bundle) error = %v", err)
	}
	directory := t.TempDir()
	bundlePath := filepath.Join(directory, "bundle.json")
	keyPath := filepath.Join(directory, "private.pem")
	outputPath := filepath.Join(directory, "envelope.json")
	if err := os.WriteFile(bundlePath, payload, 0o600); err != nil {
		t.Fatalf("WriteFile(bundle) error = %v", err)
	}
	secondKeyPath := filepath.Join(directory, "private-2.pem")
	for path, key := range map[string]ed25519.PrivateKey{keyPath: privateKey, secondKeyPath: secondPrivate} {
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey() error = %v", err)
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			t.Fatalf("WriteFile(key) error = %v", err)
		}
	}
	encodedRoot, rootErr := modeldefs.EncodeTrustRoot(2, map[string]ed25519.PublicKey{"key-1": publicKey, "key-2": secondPublic})
	if rootErr != nil {
		t.Fatalf("EncodeTrustRoot() error = %v", rootErr)
	}
	rootPath := filepath.Join(directory, "root.b64")
	mustWrite(t, rootPath, []byte(encodedRoot+"\n"))
	withoutRoot := run([]string{"-bundle", bundlePath, "-key", "key-1=" + keyPath, "-out", filepath.Join(directory, "no-root.json")}, &bytes.Buffer{})
	arguments := []string{"-bundle", bundlePath, "-trust-root", rootPath, "-key", "key-1=" + keyPath, "-key", "key-2=" + secondKeyPath, "-out", outputPath}

	firstErr := run(arguments, &bytes.Buffer{})
	secondErr := run(arguments, &bytes.Buffer{})
	raw, readErr := os.ReadFile(outputPath)
	root, rootErr := modeldefs.ParseTrustRoot(encodedRoot)
	_, verifyErr := modeldefs.Verify(raw, root, now)

	if withoutRoot == nil || !strings.Contains(withoutRoot.Error(), "-trust-root is required with -key") {
		t.Fatalf("run(-key without -trust-root) error = %v", withoutRoot)
	}
	if firstErr != nil {
		t.Fatalf("run() error = %v", firstErr)
	}
	if secondErr == nil || !strings.Contains(secondErr.Error(), "file exists") {
		t.Fatalf("second run() error = %v, want exclusive-create failure", secondErr)
	}
	if readErr != nil || rootErr != nil || verifyErr != nil {
		t.Fatalf("signed envelope errors: read=%v root=%v verify=%v", readErr, rootErr, verifyErr)
	}
}

func TestRunAssemblesDetachedSignaturesAgainstThresholdRoot(t *testing.T) {
	now := time.Now().UTC()
	payload, err := json.Marshal(modeldefs.Bundle{
		SchemaVersion: modeldefs.BundleSchemaVersion,
		Sequence:      7,
		Version:       "kms-test-v1",
		IssuedAt:      now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:     now.Add(time.Hour).Format(time.RFC3339),
		Definitions:   []modeldefs.Definition{},
	})
	if err != nil {
		t.Fatalf("Marshal(bundle) error = %v", err)
	}
	keys := map[string]ed25519.PrivateKey{}
	public := map[string]ed25519.PublicKey{}
	for _, id := range []string{"modeldefs-a-2026", "modeldefs-b-2026", "modeldefs-recovery-2026", "untrusted-key"} {
		publicKey, privateKey, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatalf("GenerateKey() error = %v", keyErr)
		}
		keys[id] = privateKey
		if id != "untrusted-key" {
			public[id] = publicKey
		}
	}
	encodedRoot, err := modeldefs.EncodeTrustRoot(2, public)
	if err != nil {
		t.Fatalf("EncodeTrustRoot() error = %v", err)
	}
	directory := t.TempDir()
	bundlePath := filepath.Join(directory, "bundle.json")
	rootPath := filepath.Join(directory, "root.txt")
	messagePath := filepath.Join(directory, "message.bin")
	mustWrite(t, bundlePath, payload)
	mustWrite(t, rootPath, []byte(encodedRoot+"\n"))

	messageErr := run([]string{"-bundle", bundlePath, "-message-out", messagePath}, &bytes.Buffer{})
	message, readErr := os.ReadFile(messagePath)
	signature := func(id string) string {
		path := filepath.Join(directory, id+".sig.b64")
		encoded := base64.StdEncoding.EncodeToString(ed25519.Sign(keys[id], message))
		mustWrite(t, path, []byte(encoded+"\n"))
		return id + "=" + path
	}
	assemble := func(out string, specs ...string) error {
		arguments := []string{"-bundle", bundlePath, "-trust-root", rootPath, "-out", filepath.Join(directory, out)}
		for _, spec := range specs {
			arguments = append(arguments, "-signature", spec)
		}
		return run(arguments, &bytes.Buffer{})
	}
	twoKMS := assemble("kms.json", signature("modeldefs-a-2026"), signature("modeldefs-b-2026"))
	recovery := assemble("recovery.json", signature("modeldefs-a-2026"), signature("modeldefs-recovery-2026"))
	onlyOne := assemble("one.json", signature("modeldefs-b-2026"), signature("untrusted-key"))
	missingRoot := run([]string{
		"-bundle", bundlePath, "-signature", signature("modeldefs-a-2026"), "-out", filepath.Join(directory, "noroot.json"),
	}, &bytes.Buffer{})
	mixed := run([]string{
		"-bundle", bundlePath, "-message-out", filepath.Join(directory, "m2.bin"), "-signature", signature("modeldefs-a-2026"),
	}, &bytes.Buffer{})

	if messageErr != nil || readErr != nil {
		t.Fatalf("message-out errors: run=%v read=%v", messageErr, readErr)
	}
	if !bytes.Equal(message, modeldefs.SignatureMessage(payload)) {
		t.Fatal("message-out did not write the domain-separated signing message")
	}
	if twoKMS != nil || recovery != nil {
		t.Fatalf("threshold assembly errors: kms=%v recovery=%v", twoKMS, recovery)
	}
	root, err := modeldefs.ParseTrustRoot(encodedRoot)
	if err != nil {
		t.Fatalf("ParseTrustRoot() error = %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(directory, "kms.json"))
	if err != nil {
		t.Fatalf("ReadFile(kms.json) error = %v", err)
	}
	if verified, verifyErr := modeldefs.Verify(raw, root, now); verifyErr != nil || verified.Bundle.Sequence != 7 {
		t.Fatalf("Verify(assembled) = %v, %v", verified, verifyErr)
	}
	if onlyOne == nil || !strings.Contains(onlyOne.Error(), "valid trusted signatures") {
		t.Fatalf("one trusted signature error = %v, want threshold rejection", onlyOne)
	}
	if _, statErr := os.Stat(filepath.Join(directory, "one.json")); !os.IsNotExist(statErr) {
		t.Fatalf("rejected assembly left an envelope behind: %v", statErr)
	}
	if missingRoot == nil || !strings.Contains(missingRoot.Error(), "-trust-root") {
		t.Fatalf("missing root error = %v", missingRoot)
	}
	if mixed == nil || !strings.Contains(mixed.Error(), "cannot be combined") {
		t.Fatalf("mixed mode error = %v", mixed)
	}
}

func mustWrite(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatalf("WriteFile(%s) error = %v", path, err)
	}
}
