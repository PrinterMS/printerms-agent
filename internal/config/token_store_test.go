package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadTokenFileReadsPlaintextAndTrimsWhitespace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := os.WriteFile(path, []byte("  dca_live_abc123\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTokenFile(path)
	if err != nil {
		t.Fatalf("ReadTokenFile: %v", err)
	}
	if got != "dca_live_abc123" {
		t.Fatalf("token = %q, want the trimmed plaintext", got)
	}
}

func TestReadTokenFileMissingFileIsNotExist(t *testing.T) {
	_, err := ReadTokenFile(filepath.Join(t.TempDir(), "device_token"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want fs.ErrNotExist so callers can tell 'not enrolled' from 'unreadable'", err)
	}
}

func TestWriteTokenFileWritesThePlaintextTokenExactly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := WriteTokenFile(path, "dca_live_abc123"); err != nil {
		t.Fatalf("WriteTokenFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "dca_live_abc123" {
		t.Fatalf("file = %q, want the plaintext token with no prefix and no newline", raw)
	}
	if strings.HasPrefix(string(raw), "dpapi:") {
		t.Fatalf("WriteTokenFile wrote a protected token: %q", raw)
	}
	assertPrivateFilePermissions(t, path)
	got, err := ReadTokenFile(path)
	if err != nil || got != "dca_live_abc123" {
		t.Fatalf("round trip = %q, %v", got, err)
	}
}

func TestWriteTokenFileReplacesAnExistingToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := WriteTokenFile(path, "old-token"); err != nil {
		t.Fatal(err)
	}
	if err := WriteTokenFile(path, "new-token"); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadTokenFile(path); err != nil || got != "new-token" {
		t.Fatalf("token = %q, %v, want new-token", got, err)
	}
}

func TestSaveTokenAndLoadTokenGoThroughThePlaintextStore(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if got := cfg.LoadToken(); got != "" {
		t.Fatalf("LoadToken before enrolment = %q, want empty", got)
	}
	if err := cfg.SaveToken("dca_live_xyz"); err != nil {
		t.Fatalf("SaveToken: %v", err)
	}
	raw, err := os.ReadFile(cfg.TokenPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "dca_live_xyz" {
		t.Fatalf("token file = %q, want plaintext", raw)
	}
	if got := cfg.LoadToken(); got != "dca_live_xyz" {
		t.Fatalf("LoadToken = %q", got)
	}
}

func TestReadTokenFileRejectsAnUnknownProtectionFormat(t *testing.T) {
	for _, content := range []string{"dpapi:v2:QUJD", "dpapi:", "dpapi:v1", "dpapi:V1:QUJD"} {
		path := filepath.Join(t.TempDir(), "device_token")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadTokenFile(path)
		if err == nil {
			t.Fatalf("%q: ReadTokenFile accepted it and returned %q", content, got)
		}
		if got != "" {
			t.Fatalf("%q: token = %q on error, want empty", content, got)
		}
		if strings.Contains(err.Error(), "QUJD") {
			t.Fatalf("%q: error %q echoes the protected content", content, err)
		}
	}
}

func TestParseTokenFileMatchesReadTokenFile(t *testing.T) {
	if got, err := ParseTokenFile([]byte(" dca_live_abc123\r\n")); err != nil || got != "dca_live_abc123" {
		t.Fatalf("ParseTokenFile(plaintext) = %q, %v, want the trimmed plaintext", got, err)
	}
	for _, content := range []string{"", "  \r\n", "dpapi:v2:QUJD", "dpapi:v1:", "dpapi:v1:***", "dpapi:v1:QUJD"} {
		path := filepath.Join(t.TempDir(), "device_token")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		parsed, parseErr := ParseTokenFile([]byte(content))
		read, readErr := ReadTokenFile(path)
		if parsed != read || (parseErr == nil) != (readErr == nil) {
			t.Fatalf("%q: ParseTokenFile = %q, %v but ReadTokenFile = %q, %v", content, parsed, parseErr, read, readErr)
		}
		if strings.HasPrefix(strings.TrimSpace(content), "dpapi:") && (parseErr == nil || parsed != "") {
			t.Fatalf("%q: ParseTokenFile = %q, %v, want an error and no token", content, parsed, parseErr)
		}
	}
}

func TestReadTokenFileRefusesAnOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", maxTokenFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadTokenFile(path); err == nil || got != "" {
		t.Fatalf("ReadTokenFile = %d bytes, %v, want an error and no token", len(got), err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("a", maxTokenFileBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadTokenFile(path); err != nil || len(got) != maxTokenFileBytes {
		t.Fatalf("ReadTokenFile at the bound = %d bytes, %v", len(got), err)
	}
}
