package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTokenProtectionHoldLifecycle(t *testing.T) {
	dataDir := t.TempDir()
	if TokenProtectionHeld(dataDir) {
		t.Fatal("TokenProtectionHeld = true without a marker")
	}
	if err := HoldTokenProtection(dataDir); err != nil {
		t.Fatalf("HoldTokenProtection: %v", err)
	}
	if !TokenProtectionHeld(dataDir) {
		t.Fatal("TokenProtectionHeld = false after HoldTokenProtection")
	}
	if filepath.Dir(TokenProtectionHoldPath(dataDir)) != dataDir {
		t.Fatalf("hold marker %q is not in the data directory", TokenProtectionHoldPath(dataDir))
	}
	if err := ReleaseTokenProtectionHold(dataDir); err != nil {
		t.Fatalf("ReleaseTokenProtectionHold: %v", err)
	}
	if TokenProtectionHeld(dataDir) {
		t.Fatal("TokenProtectionHeld = true after the hold was released")
	}
	if err := ReleaseTokenProtectionHold(dataDir); err != nil {
		t.Fatalf("second ReleaseTokenProtectionHold: %v", err)
	}
}

func TestTokenProtectionIsNotHeldForAMissingDataDirectory(t *testing.T) {
	if TokenProtectionHeld(filepath.Join(t.TempDir(), "missing")) {
		t.Fatal("TokenProtectionHeld = true for a data directory that does not exist")
	}
}

func TestTokenProtectionHoldCountsAnyObjectAtThePath(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Mkdir(TokenProtectionHoldPath(dataDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if !TokenProtectionHeld(dataDir) {
		t.Fatal("TokenProtectionHeld = false although something exists at the marker path")
	}
}

func TestTokenFileStorageReportsTheStoredForm(t *testing.T) {
	dataDir := t.TempDir()
	path := filepath.Join(dataDir, "device_token")
	if got := TokenFileStorage(path); got != TokenStorageFile {
		t.Fatalf("missing token file: storage = %q, want %q", got, TokenStorageFile)
	}
	if err := WriteTokenFile(path, "dca_live_abc123"); err != nil {
		t.Fatal(err)
	}
	if got := TokenFileStorage(path); got != TokenStorageFile {
		t.Fatalf("plaintext token: storage = %q, want %q", got, TokenStorageFile)
	}
	if err := os.WriteFile(path, []byte("  dpapi:v1:AQAAANCMnd8BFdERjHoAwE/Cl+s=\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := TokenFileStorage(path); got != TokenStorageDPAPI {
		t.Fatalf("protected token: storage = %q, want %q", got, TokenStorageDPAPI)
	}
	if err := os.WriteFile(path, []byte("dpapi:v2:AQAA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := TokenFileStorage(path); got != TokenStorageFile {
		t.Fatalf("dpapi:v2 token: storage = %q, want %q", got, TokenStorageFile)
	}
}

func TestWriteProtectedTokenFileRefusesAnEmptyTokenOnEveryPlatform(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device_token")
	if err := WriteProtectedTokenFile(path, " \t\n"); err == nil {
		t.Fatal("WriteProtectedTokenFile accepted an empty token")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("an empty token left a file behind (stat error %v)", err)
	}
}

func TestSaveProtectedTokenRoundTripsThroughLoadToken(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if err := cfg.SaveProtectedToken("dca_live_abc123"); err != nil {
		t.Fatalf("SaveProtectedToken: %v", err)
	}
	if got := cfg.LoadToken(); got != "dca_live_abc123" {
		t.Fatalf("LoadToken = %q, want the saved token", got)
	}
	want := TokenStorageFile
	if TokenProtectionAvailable() {
		want = TokenStorageDPAPI
	}
	if got := TokenFileStorage(cfg.TokenPath()); got != want {
		t.Fatalf("storage = %q, want %q", got, want)
	}
}

func TestSaveProtectedTokenReportsAFailedWrite(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{DataDir: parent}
	if err := cfg.SaveProtectedToken("dca_live_abc123"); err == nil {
		t.Fatal("SaveProtectedToken succeeded although the data directory is a file")
	}
}

func TestSetupReadsProtectedTokenNeedsARegularMarkerFile(t *testing.T) {
	if SetupReadsProtectedToken("") || SetupReadsProtectedToken("   ") {
		t.Fatal("an empty installation directory counts as marked")
	}
	installDir := t.TempDir()
	if SetupReadsProtectedToken(installDir) {
		t.Fatal("an installation directory without the marker counts as marked")
	}
	if SetupReadsProtectedToken(filepath.Join(installDir, "missing")) {
		t.Fatal("a missing installation directory counts as marked")
	}
	if err := MarkSetupReadsProtectedToken(installDir); err != nil {
		t.Fatalf("MarkSetupReadsProtectedToken: %v", err)
	}
	if !SetupReadsProtectedToken(installDir) {
		t.Fatal("the marked installation directory does not count as marked")
	}
	if filepath.Dir(SetupReadsProtectedTokenPath(installDir)) != installDir {
		t.Fatalf("marker %q is not in the installation directory", SetupReadsProtectedTokenPath(installDir))
	}

	other := t.TempDir()
	if err := os.Mkdir(SetupReadsProtectedTokenPath(other), 0o700); err != nil {
		t.Fatal(err)
	}
	if SetupReadsProtectedToken(other) {
		t.Fatal("a directory at the marker path counts as marked")
	}
}
