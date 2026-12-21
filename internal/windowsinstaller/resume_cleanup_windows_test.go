//go:build windows

package windowsinstaller

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFindActivationWorkspaceKeepsOldMatchingApprovedIdentity(t *testing.T) {
	t.Parallel()

	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls++
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	release := developmentReleaseForResumeTest(server.URL)
	ticket := installationTicketForTest(21)
	token := deviceTokenForTest(22)
	transactions := protectedTransactionsRootForResumeTest(t)
	workspace := writeProtectedActivationWorkspace(t, transactions, strings.Repeat("a", 32), newActivationResumeRecord(ticket, release, time.Now().Add(-45*24*time.Hour)), token)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	resumed, found, err := findActivationWorkspace(context.Background(), transactions, release, ticket, logger)
	if err != nil {
		t.Fatal(err)
	}
	if !found || resumed.Root != workspace.Root {
		t.Fatalf("matching workspace was not resumed: found=%v root=%q", found, resumed.Root)
	}
	if calls != 0 {
		t.Fatalf("matching workspace identity was revoked %d time(s)", calls)
	}
	if _, err := os.Stat(workspace.tokenPath()); err != nil {
		t.Fatalf("matching workspace token was removed: %v", err)
	}
}

func TestFindActivationWorkspaceRevokesOtherTicketBeforeCleanup(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	release := developmentReleaseForResumeTest(server.URL)
	currentTicket := installationTicketForTest(23)
	otherTicket := installationTicketForTest(24)
	transactions := protectedTransactionsRootForResumeTest(t)
	other := writeProtectedActivationWorkspace(t, transactions, strings.Repeat("b", 32), newActivationResumeRecord(otherTicket, release, time.Now().Add(-31*24*time.Hour)), deviceTokenForTest(25))

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, _, err := findActivationWorkspace(context.Background(), transactions, release, currentTicket, logger); err == nil {
		t.Fatal("failed revocation did not stop activation workspace cleanup")
	}
	if _, err := os.Stat(other.Root); err != nil {
		t.Fatalf("other-ticket workspace was deleted after failed revocation: %v", err)
	}
	if _, err := os.Stat(other.tokenPath()); err != nil {
		t.Fatalf("other-ticket token was deleted after failed revocation: %v", err)
	}
}

func TestFindActivationWorkspaceConsolidatesMatchingDuplicateWithoutRevocation(t *testing.T) {
	t.Parallel()

	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls++
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	release := developmentReleaseForResumeTest(server.URL)
	ticket := installationTicketForTest(26)
	token := deviceTokenForTest(27)
	transactions := protectedTransactionsRootForResumeTest(t)
	newest := writeProtectedActivationWorkspace(t, transactions, strings.Repeat("c", 32), newActivationResumeRecord(ticket, release, time.Now()), token)
	older := writeProtectedActivationWorkspace(t, transactions, strings.Repeat("d", 32), newActivationResumeRecord(ticket, release, time.Now().Add(-time.Hour)), token)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	resumed, found, err := findActivationWorkspace(context.Background(), transactions, release, ticket, logger)
	if err != nil {
		t.Fatal(err)
	}
	if !found || resumed.Root != newest.Root {
		t.Fatalf("newest duplicate was not selected: found=%v root=%q", found, resumed.Root)
	}
	if calls != 0 {
		t.Fatalf("matching duplicate identity was revoked %d time(s)", calls)
	}
	if _, err := os.Stat(older.Root); !os.IsNotExist(err) {
		t.Fatalf("older matching duplicate survived consolidation: %v", err)
	}
}

func TestFindActivationWorkspaceFailsClosedForConflictingMatchingDuplicates(t *testing.T) {
	t.Parallel()

	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls++
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	release := developmentReleaseForResumeTest(server.URL)
	ticket := installationTicketForTest(28)
	transactions := protectedTransactionsRootForResumeTest(t)
	newest := writeProtectedActivationWorkspace(t, transactions, strings.Repeat("e", 32), newActivationResumeRecord(ticket, release, time.Now()), deviceTokenForTest(29))
	older := writeProtectedActivationWorkspace(t, transactions, strings.Repeat("f", 32), newActivationResumeRecord(ticket, release, time.Now().Add(-time.Hour)), deviceTokenForTest(30))

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, _, err := findActivationWorkspace(context.Background(), transactions, release, ticket, logger); err == nil {
		t.Fatal("conflicting matching approved identities were silently consolidated")
	}
	if calls != 0 {
		t.Fatalf("matching identity was revoked %d time(s)", calls)
	}
	for _, root := range []string{newest.Root, older.Root} {
		if _, err := os.Stat(root); err != nil {
			t.Fatalf("conflicting matching workspace %s was removed: %v", root, err)
		}
	}
}

func writeProtectedActivationWorkspace(t *testing.T, transactions, nonce string, record activationResumeRecord, token string) activationWorkspace {
	t.Helper()
	workspace := activationWorkspaceForRoot(filepath.Join(transactions, nonce))
	if err := os.MkdirAll(workspace.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAdministratorOnlyAtomic(workspace.ResumePath, encoded); err != nil {
		t.Fatal(err)
	}
	if err := writeAdministratorOnlyAtomic(workspace.tokenPath(), []byte(token)); err != nil {
		t.Fatal(err)
	}
	workspace.CreatedAt = record.CreatedAt
	return workspace
}

func protectedTransactionsRootForResumeTest(t *testing.T) string {
	t.Helper()
	requireElevatedBoundaryTest(t)
	transactions := filepath.Join(t.TempDir(), "PrinterMS", "Installer", "Transactions")
	if err := createProtectedDirectory(transactions, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	return transactions
}

func developmentReleaseForResumeTest(serverURL string) ReleaseInfo {
	return ReleaseInfo{
		Version:           "v1.4.0",
		Channel:           ReleaseChannelDevelopment,
		ServerURL:         serverURL,
		AgentSHA256:       strings.Repeat("ab", 32),
		SignerIdentityEKU: "1.3.6.1.4.1.311.97.1",
		Development:       true,
	}
}

func installationTicketForTest(value byte) string {
	return "dca_install_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, value))
}

func deviceTokenForTest(value byte) string {
	return "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, value))
}
