package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

func TestRunBuildsValidatedManifestFromExactRawArtifacts(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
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
	directory := t.TempDir()
	rootPath := filepath.Join(directory, "root.txt")
	if err := os.WriteFile(rootPath, []byte(rootEncoded), 0o600); err != nil {
		t.Fatal(err)
	}
	platforms := []string{"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"}
	arguments := []string{
		"-sequence", "7", "-version", "1.2.3", "-minimum-supported-version", "1.0.0",
		"-issued-at", "2026-07-15T12:00:00Z", "-expires-at", "2026-07-22T12:00:00Z",
		"-base-url", "https://updates.printerms.com/agent-v1.2.3", "-trust-root", rootPath,
		"-out", filepath.Join(directory, "manifest.json"),
		"-note", "Biztonságosabb automatikus frissítés.",
		"-note", "Gyorsabb nyomtatófelderítés.",
	}
	for index, platform := range platforms {
		name := "printerms-agent_update_" + platform
		if platform == "windows_amd64" {
			name += ".exe"
		}
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, bytes.Repeat([]byte{byte(index + 1)}, index+10), 0o600); err != nil {
			t.Fatal(err)
		}
		arguments = append(arguments, "-artifact", platform+"="+path)
	}
	var stderr bytes.Buffer
	if err := run(arguments, &stderr); err != nil {
		t.Fatalf("run() error = %v, stderr = %s", err, stderr.String())
	}
	payload, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := agentupdate.ParseTrustRoot(rootEncoded)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := agentupdate.ValidateManifest(payload, root, time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Sequence != 7 || manifest.Version != "1.2.3" || len(manifest.Artifacts) != 5 || len(manifest.ReleaseNotes) != 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	for index, artifact := range manifest.Artifacts {
		if index > 0 && manifest.Artifacts[index-1].Platform >= artifact.Platform {
			t.Fatalf("artifacts are not deterministically sorted: %+v", manifest.Artifacts)
		}
		if !strings.HasPrefix(artifact.URL, "https://updates.printerms.com/agent-v1.2.3/") || artifact.Size < 10 {
			t.Fatalf("unexpected artifact: %+v", artifact)
		}
	}
}

func TestBuildArtifactsRejectsDuplicatePlatform(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "agent")
	if err := os.WriteFile(path, []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := buildArtifacts([]string{
		"darwin_amd64=" + path, "darwin_amd64=" + path, "linux_amd64=" + path,
		"linux_arm64=" + path, "windows_amd64=" + path,
	}, "https://updates.printerms.com/release")
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("buildArtifacts() error = %v", err)
	}
}

func TestCanonicalUTCRejectsOffsetTimestamp(t *testing.T) {
	if _, err := canonicalUTC("2026-07-15T14:00:00+02:00"); err == nil {
		t.Fatal("canonicalUTC accepted an offset timestamp")
	}
}
