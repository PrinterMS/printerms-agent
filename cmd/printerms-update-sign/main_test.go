package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

func TestRunSignsManifestWithTrustedOfflineKey(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondPublicKey, secondPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootEncoded, err := agentupdate.EncodeTrustRoot(2, map[string]ed25519.PublicKey{
		"update-2026": publicKey, "update-2026-b": secondPublicKey,
	}, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	rootPath := filepath.Join(directory, "root.txt")
	if err := os.WriteFile(rootPath, []byte(rootEncoded+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	encodedPrivate, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(directory, "private.pem")
	if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedPrivate}), 0o600); err != nil {
		t.Fatal(err)
	}
	encodedSecondPrivate, err := x509.MarshalPKCS8PrivateKey(secondPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	secondPrivatePath := filepath.Join(directory, "private-b.pem")
	if err := os.WriteFile(secondPrivatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedSecondPrivate}), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	manifest := agentupdate.Manifest{
		SchemaVersion: 1, Sequence: 1, Version: "1.0.0", MinimumSupportedVersion: "0.1.0",
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
	}
	for index, platform := range []string{"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"} {
		manifest.Artifacts = append(manifest.Artifacts, agentupdate.Artifact{
			Platform: platform, URL: "https://updates.printerms.com/1.0.0/" + platform,
			SHA256: strings.Repeat(string(rune('a'+index)), 64), Size: 10_000_000,
		})
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(directory, "manifest.json")
	if err := os.WriteFile(manifestPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(directory, "envelope.json")
	var stderr bytes.Buffer
	if err := run([]string{
		"-manifest", manifestPath, "-trust-root", rootPath, "-out", outputPath,
		"-key", "update-2026=" + privatePath, "-key", "update-2026-b=" + secondPrivatePath,
	}, &stderr); err != nil {
		t.Fatalf("run() error = %v, stderr = %s", err, stderr.String())
	}
	envelope, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	root, err := agentupdate.ParseTrustRoot(rootEncoded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentupdate.Verify(envelope, root, now); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}

func TestRunAssemblesThresholdEnvelopeFromDetachedSignatures(t *testing.T) {
	publicA, privateA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicB, privateB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootEncoded, err := agentupdate.EncodeTrustRoot(2, map[string]ed25519.PublicKey{
		"release-a": publicA,
		"release-b": publicB,
	}, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	rootPath := filepath.Join(directory, "root.txt")
	if err := os.WriteFile(rootPath, []byte(rootEncoded), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := validPayload(t)
	manifestPath := filepath.Join(directory, "manifest.json")
	if err := os.WriteFile(manifestPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	messagePath := filepath.Join(directory, "message.bin")
	var stderr bytes.Buffer
	if err := run([]string{
		"-manifest", manifestPath, "-trust-root", rootPath, "-message-out", messagePath,
	}, &stderr); err != nil {
		t.Fatalf("prepare signing message: %v, stderr = %s", err, stderr.String())
	}
	message, err := os.ReadFile(messagePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(message, agentupdate.SignatureMessage(payload)) {
		t.Fatal("signing message does not match the domain-separated manifest")
	}
	signaturePaths := make([]string, 0, 2)
	for index, signature := range [][]byte{ed25519.Sign(privateA, message), ed25519.Sign(privateB, message)} {
		path := filepath.Join(directory, fmt.Sprintf("signature-%d.txt", index))
		if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(signature)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		signaturePaths = append(signaturePaths, path)
	}
	outputPath := filepath.Join(directory, "envelope.json")
	if err := run([]string{
		"-manifest", manifestPath, "-trust-root", rootPath, "-out", outputPath,
		"-signature", "release-a=" + signaturePaths[0],
		"-signature", "release-b=" + signaturePaths[1],
	}, &stderr); err != nil {
		t.Fatalf("assemble signed envelope: %v, stderr = %s", err, stderr.String())
	}
	envelope, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	root, err := agentupdate.ParseTrustRoot(rootEncoded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentupdate.Verify(envelope, root, time.Now().UTC()); err != nil {
		t.Fatalf("verify assembled envelope: %v", err)
	}
}

func validPayload(t *testing.T) []byte {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	manifest := agentupdate.Manifest{
		SchemaVersion: 1, Sequence: 1, Version: "1.0.0", MinimumSupportedVersion: "0.1.0",
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
	}
	for index, platform := range []string{"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"} {
		manifest.Artifacts = append(manifest.Artifacts, agentupdate.Artifact{
			Platform: platform, URL: "https://updates.printerms.com/1.0.0/" + platform,
			SHA256: strings.Repeat(string(rune('a'+index)), 64), Size: 10_000_000,
		})
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}
