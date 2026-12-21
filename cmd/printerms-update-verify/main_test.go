package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

func TestRunVerifiesAndPrintsReviewedTuple(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondPublicKey, secondPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootEncoded, err := agentupdate.EncodeTrustRoot(
		2, map[string]ed25519.PublicKey{"release-2026": publicKey, "release-2026-b": secondPublicKey},
		[]string{"https://updates.printerms.com"},
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	manifest := agentupdate.Manifest{
		SchemaVersion: 1, Sequence: 9, Version: "1.4.0", MinimumSupportedVersion: "1.0.0",
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
	}
	for index, platform := range []string{"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"} {
		manifest.Artifacts = append(manifest.Artifacts, agentupdate.Artifact{
			Platform: platform, URL: "https://updates.printerms.com/1.4.0/" + platform,
			SHA256: strings.Repeat(string(rune('a'+index)), 64), Size: int64(index + 1),
		})
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	root, err := agentupdate.ParseTrustRoot(rootEncoded)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := agentupdate.Sign(payload, []agentupdate.PrivateSigner{
		{KeyID: "release-2026", PrivateKey: privateKey}, {KeyID: "release-2026-b", PrivateKey: secondPrivateKey},
	}, now, root)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	rootPath, envelopePath := filepath.Join(directory, "root.txt"), filepath.Join(directory, "envelope.json")
	if err := os.WriteFile(rootPath, []byte(rootEncoded), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envelopePath, envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-envelope", envelopePath, "-trust-root", rootPath}, &stdout, &stderr, func() time.Time { return now }); err != nil {
		t.Fatalf("run() error = %v, stderr = %s", err, stderr.String())
	}
	var report verificationReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Version != "1.4.0" || report.Sequence != 9 || len(report.Artifacts) != 5 || len(report.EnvelopeSHA256) != 64 {
		t.Fatalf("unexpected verification report: %+v", report)
	}
}

func TestRunRejectsTamperedEnvelope(t *testing.T) {
	directory := t.TempDir()
	rootPath, envelopePath := filepath.Join(directory, "root.txt"), filepath.Join(directory, "envelope.json")
	if err := os.WriteFile(rootPath, []byte("not-a-root"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envelopePath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-envelope", envelopePath, "-trust-root", rootPath}, io.Discard, io.Discard, time.Now); err == nil {
		t.Fatal("run accepted a tampered/untrusted envelope")
	}
}
