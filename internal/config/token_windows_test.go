//go:build windows

package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func protectForTest(t *testing.T, token string) string {
	t.Helper()
	plain := []byte(token)
	in := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		t.Fatalf("CryptProtectData: %v", err)
	}
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) }()
	blob := unsafe.Slice(out.Data, out.Size)
	return "dpapi:v1:" + base64.StdEncoding.EncodeToString(blob)
}

func TestReadTokenFileUnprotectsADPAPIToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := os.WriteFile(path, []byte(protectForTest(t, "dca_live_abc123")+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTokenFile(path)
	if err != nil {
		t.Fatalf("ReadTokenFile: %v", err)
	}
	if got != "dca_live_abc123" {
		t.Fatalf("token = %q, want the unprotected token", got)
	}
}

func TestReadTokenFileStillReadsPlaintextOnWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := os.WriteFile(path, []byte("dca_live_plain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTokenFile(path)
	if err != nil || got != "dca_live_plain" {
		t.Fatalf("token = %q, %v, want dca_live_plain", got, err)
	}
}

func TestReadTokenFileRejectsACorruptProtectedToken(t *testing.T) {
	valid := protectForTest(t, "dca_live_abc123")
	cases := map[string]string{
		"prefix with nothing after it": "dpapi:v1:",
		"not base64":                   "dpapi:v1:***not base64***",
		"base64 that is not a blob":    "dpapi:v1:" + base64.StdEncoding.EncodeToString([]byte("definitely not a DPAPI blob")),
		"truncated blob":               valid[:len(valid)-12],
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "device_token")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := ReadTokenFile(path)
			if err == nil {
				t.Fatalf("ReadTokenFile accepted a corrupt protected token and returned %q", got)
			}
			if got != "" {
				t.Fatalf("token = %q on error, want empty", got)
			}
		})
	}
}

func TestReadTokenFileUnknownProtectionVersionIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := os.WriteFile(path, []byte("dpapi:v2:"+strings.TrimPrefix(protectForTest(t, "x"), "dpapi:v1:")), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadTokenFile(path); err == nil {
		t.Fatalf("a dpapi:v2: token was accepted and returned %q", got)
	}
}

func TestWriteTokenFileIsPlaintextOnWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := WriteTokenFile(path, "dca_live_abc123"); err != nil {
		t.Fatalf("WriteTokenFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "dca_live_abc123" {
		t.Fatalf("file = %q, want the plaintext token (DPAPI writes ship one release later)", raw)
	}
	assertPrivateFilePermissions(t, path)
}

func TestLoadTokenReadsADPAPIToken(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if err := os.WriteFile(cfg.TokenPath(), []byte(protectForTest(t, "dca_live_abc123")), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := cfg.LoadToken(); got != "dca_live_abc123" {
		t.Fatalf("LoadToken = %q, want the unprotected token", got)
	}
}

func TestWriteProtectedTokenFileRoundTripsOnWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := WriteProtectedTokenFile(path, "dca_live_abc123"); err != nil {
		t.Fatalf("WriteProtectedTokenFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if !strings.HasPrefix(content, "dpapi:v1:") {
		t.Fatalf("file = %q, want a dpapi:v1: blob", content)
	}
	if strings.Contains(content, "dca_live_abc123") {
		t.Fatal("the protected file still contains the plaintext token")
	}
	if _, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(content, "dpapi:v1:")); err != nil {
		t.Fatalf("the blob is not standard base64: %v", err)
	}
	got, err := ReadTokenFile(path)
	if err != nil || got != "dca_live_abc123" {
		t.Fatalf("ReadTokenFile = %q, %v, want the original token", got, err)
	}
	assertPrivateFilePermissions(t, path)
}

func TestWriteProtectedTokenFileReplacesAPlaintextToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := WriteTokenFile(path, "dca_live_old"); err != nil {
		t.Fatal(err)
	}
	if err := WriteProtectedTokenFile(path, "dca_live_new"); err != nil {
		t.Fatalf("WriteProtectedTokenFile: %v", err)
	}
	got, err := ReadTokenFile(path)
	if err != nil || got != "dca_live_new" {
		t.Fatalf("ReadTokenFile = %q, %v, want dca_live_new", got, err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(raw), "dpapi:v1:") {
		t.Fatalf("file = %q, want it protected", raw)
	}
}

func TestTokenProtectionIsAvailableOnWindows(t *testing.T) {
	if !TokenProtectionAvailable() {
		t.Fatal("TokenProtectionAvailable = false on Windows")
	}
}
