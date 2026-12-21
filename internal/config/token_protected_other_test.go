//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteProtectedTokenFileFallsBackToThePrivatePlaintextFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := WriteProtectedTokenFile(path, "dca_live_abc123"); err != nil {
		t.Fatalf("WriteProtectedTokenFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "dca_live_abc123" {
		t.Fatalf("file = %q, want the plaintext token where no platform protection exists", raw)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %o, want 600", info.Mode().Perm())
	}
	got, err := ReadTokenFile(path)
	if err != nil || got != "dca_live_abc123" {
		t.Fatalf("ReadTokenFile = %q, %v", got, err)
	}
}

func TestTokenProtectionIsUnavailableOutsideWindows(t *testing.T) {
	if TokenProtectionAvailable() {
		t.Fatal("TokenProtectionAvailable = true on a platform without DPAPI")
	}
}
