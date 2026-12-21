//go:build darwin || linux

package selfupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testHealthNonce = "0123456789abcdef0123456789abcdef"

func writeHealth(t *testing.T, dir string, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, healthyFileName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func testOwners() []uint32 { return []uint32{uint32(os.Geteuid())} } //nolint:gosec // test UID

func TestWaitForHealthyReadsAValidAcknowledgement(t *testing.T) {
	dir := t.TempDir()
	writeHealth(t, dir, `{"schema_version":1,"nonce":"`+testHealthNonce+`","version":"1.2.3"}`)
	if err := waitForHealthy(dir, testHealthNonce, "1.2.3", testOwners(), time.Second); err != nil {
		t.Fatalf("waitForHealthy() error = %v", err)
	}
	if err := waitForHealthy(dir, testHealthNonce, "1.2.4", testOwners(), time.Second); err == nil {
		t.Fatal("acknowledgement for another version was accepted")
	}
}

func TestWaitForHealthyRejectsASymlinkedAcknowledgement(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte(`{"schema_version":1,"nonce":"`+testHealthNonce+`","version":"1.2.3"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, healthyFileName)); err != nil {
		t.Fatal(err)
	}
	if err := waitForHealthy(dir, testHealthNonce, "1.2.3", testOwners(), 300*time.Millisecond); err == nil {
		t.Fatal("symlinked health acknowledgement was followed")
	}
	if _, err := readTrustedUpdateFile(filepath.Join(dir, healthyFileName), testOwners(), 0o600, protocolMaxBytes); err == nil {
		t.Fatal("readTrustedUpdateFile followed a symlink")
	}
}

func TestWaitForHealthyRejectsAnOversizedAcknowledgement(t *testing.T) {
	dir := t.TempDir()
	writeHealth(t, dir, `{"schema_version":1,"nonce":"`+testHealthNonce+`","version":"1.2.3","pad":"`+strings.Repeat("x", protocolMaxBytes)+`"}`)
	err := waitForHealthy(dir, testHealthNonce, "1.2.3", testOwners(), time.Second)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized acknowledgement: err = %v", err)
	}
}

func TestWaitForCommitRefusesAnUntrustedMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "update.commit")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := waitForCommit(path, testOwners(), time.Second); err != nil {
		t.Fatalf("trusted commit rejected: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := waitForCommit(path, testOwners(), time.Second); err == nil {
		t.Fatal("commit marker with a wider mode was accepted")
	}
}
