//go:build windows

package windowsinstaller

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadTransactionJournalRejectsOldSchemaWithoutProvenance(t *testing.T) {
	requireElevatedBoundaryTest(t)
	t.Parallel()

	nonce := strings.Repeat("a", 32)
	journalPath := filepath.Join(t.TempDir(), commitJournalFile)
	if err := writeAdministratorOnlyAtomic(journalPath, []byte(`{"schema":1,"nonce":"`+nonce+`"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTransactionJournal(journalPath, nonce, Paths{}); err == nil || !strings.Contains(err.Error(), "transaction journal identity is invalid") {
		t.Fatalf("schema-1 journal error = %v, want journal identity rejection", err)
	}
}

func TestRequireIdentitySourceCoverageRejectsUnjournaledToken(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	token := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 17))
	tokenPath := filepath.Join(dataDir, "device_token")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := requireIdentitySourceCoverage([]string{dataDir}, nil); err == nil {
		t.Fatal("token without journaled provenance was accepted")
	}
	if _, err := os.Stat(tokenPath); err != nil {
		t.Fatalf("unjournaled token was removed: %v", err)
	}
}

func TestCommittedOrphanReplacementDoesNotRequireProvenanceForNewToken(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	currentToken := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 29))
	if err := os.WriteFile(filepath.Join(dataDir, "device_token"), []byte(currentToken), 0o600); err != nil {
		t.Fatal(err)
	}
	tx := transaction{
		paths:              Paths{DataDir: dataDir},
		hadDataDir:         true,
		createdDataDir:     true,
		quarantineOldState: true,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := tx.revokePreviousIdentity(context.Background(), logger); err != nil {
		t.Fatalf("committed orphan replacement rejected its installed new token: %v", err)
	}
}

func TestIdentityPreservingUpdateNeverRevokesRotatedFixedIdentity(t *testing.T) {
	t.Parallel()

	oldToken := deviceTokenForTest(31)
	rotatedToken := deviceTokenForTest(32)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls++
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	fixedDataDir := t.TempDir()
	legacyDataDir := t.TempDir()
	for path, token := range map[string]string{fixedDataDir: rotatedToken, legacyDataDir: oldToken} {
		if err := os.WriteFile(filepath.Join(path, "device_token"), []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	provenance := newIdentityProvenance(ReleaseChannelDevelopment, server.URL)
	tx := transaction{
		paths:                 Paths{DataDir: fixedDataDir},
		hadDataDir:            true,
		preserveIdentity:      true,
		preservedIdentityHash: hashInstallerSecret(oldToken),
		legacyDataDirs:        []string{legacyDataDir},
		previousIdentities: []identitySource{
			newIdentitySource(fixedDataDir, "", provenance),
			newIdentitySource(legacyDataDir, "", provenance),
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := tx.revokePreviousIdentity(context.Background(), logger); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("preserved identity lineage was revoked %d time(s)", calls)
	}
	for path, expected := range map[string]string{fixedDataDir: rotatedToken, legacyDataDir: oldToken} {
		actual, err := readFixedDeviceToken(path)
		if err != nil || actual != expected {
			t.Fatalf("preserved token at %s changed: token=%q error=%v", path, actual, err)
		}
	}
}

func TestValidateJournalIdentitySourcesRejectsCrossChannelOrigin(t *testing.T) {
	t.Parallel()

	dataDir := filepath.Clean(`C:\ProgramData\PrinterMS\Agent`)
	journal := transactionJournal{
		PreviousIdentities: []identitySource{{
			DataDir:   dataDir,
			Channel:   ReleaseChannelProduction,
			ServerURL: "https://api-staging.printerms.com",
		}},
	}
	if err := validateJournalIdentitySources(Paths{DataDir: dataDir}, journal); err == nil {
		t.Fatal("journal accepted a cross-channel identity origin")
	}
}
