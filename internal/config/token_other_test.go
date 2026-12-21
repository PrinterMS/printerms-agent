//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTokenFileIsPrivateOutsideWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := WriteTokenFile(path, "dca_live_abc123"); err != nil {
		t.Fatalf("WriteTokenFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestReadTokenFileRefusesAProtectedTokenOutsideWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := os.WriteFile(path, []byte("dpapi:v1:AQAAANCMnd8BFdERjHoAwE/Cl+s="), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTokenFile(path)
	if err == nil {
		t.Fatalf("ReadTokenFile returned %q with no error for a dpapi:v1: token on a platform without DPAPI", got)
	}
	if got != "" {
		t.Fatalf("token = %q on error, want empty so the blob is never sent as a bearer token", got)
	}
}

func TestLoadTokenIsEmptyForAProtectedTokenOutsideWindows(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if err := os.WriteFile(cfg.TokenPath(), []byte("dpapi:v1:AQAAANCMnd8BFdERjHoAwE/Cl+s="), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := cfg.LoadToken(); got != "" {
		t.Fatalf("LoadToken = %q, want empty: the protected blob must never be used as the device token", got)
	}
}
