//go:build windows

package windowsinstaller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestScanInstallerTransactionRootsPrunesInertWorkspacesBeforeApplyingCandidateLimit(t *testing.T) {
	requireElevatedBoundaryTest(t)
	transactions := protectedTransactionsRootForResumeTest(t)
	inertRoots := make([]string, 0, 3)
	for index, nonceCharacter := range []string{"1", "2", "3"} {
		workspace := activationWorkspaceForRoot(filepath.Join(transactions, strings.Repeat(nonceCharacter, 32)))
		if err := createProtectedDirectory(workspace.StateDir, systemAdministratorsDirectorySDDL); err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			if err := writeAdministratorOnlyAtomic(workspace.StagedAgent, []byte("stale staged agent")); err != nil {
				t.Fatal(err)
			}
		}
		if index == 1 {
			temporaryResume := filepath.Join(workspace.Root, "."+activationResumeFile+".admin-tmp-"+strings.Repeat("a", 32))
			if err := writeAdministratorOnlyAtomic(temporaryResume, []byte("interrupted non-credential replacement")); err != nil {
				t.Fatal(err)
			}
		}
		inertRoots = append(inertRoots, workspace.Root)
	}
	if err := os.WriteFile(filepath.Join(transactions, "unrelated-entry.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}

	release := developmentReleaseForResumeTest("http://127.0.0.1:18181")
	retained := writeProtectedActivationWorkspace(
		t,
		transactions,
		strings.Repeat("4", 32),
		newActivationResumeRecord(installationTicketForTest(40), release, time.Now()),
		deviceTokenForTest(41),
	)

	candidates, err := scanInstallerTransactionRootsWithLimit(transactions, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].Root != retained.Root {
		t.Fatalf("unexpected retained candidates: %+v", candidates)
	}
	for _, root := range inertRoots {
		if _, err := os.Lstat(root); !os.IsNotExist(err) {
			t.Fatalf("inert journal-less workspace survived pruning at %s: %v", root, err)
		}
	}
}

func TestScanInstallerTransactionRootsLimitsRetainedCandidates(t *testing.T) {
	requireElevatedBoundaryTest(t)
	transactions := protectedTransactionsRootForResumeTest(t)
	release := developmentReleaseForResumeTest("http://127.0.0.1:18181")
	for index, nonceCharacter := range []string{"5", "6"} {
		writeProtectedActivationWorkspace(
			t,
			transactions,
			strings.Repeat(nonceCharacter, 32),
			newActivationResumeRecord(installationTicketForTest(byte(42+index)), release, time.Now()),
			deviceTokenForTest(byte(44+index)),
		)
	}

	if _, err := scanInstallerTransactionRootsWithLimit(transactions, 1); err == nil || !strings.Contains(err.Error(), "too many protected installer transactions") {
		t.Fatalf("retained candidate limit was not enforced: %v", err)
	}
}

func TestScanInstallerTransactionRootsRejectsCredentialWithoutProvenance(t *testing.T) {
	requireElevatedBoundaryTest(t)
	transactions := protectedTransactionsRootForResumeTest(t)
	workspace := activationWorkspaceForRoot(filepath.Join(transactions, strings.Repeat("7", 32)))
	if err := createProtectedDirectory(workspace.StateDir, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	if err := writeAdministratorOnlyAtomic(workspace.tokenPath(), []byte(deviceTokenForTest(47))); err != nil {
		t.Fatal(err)
	}

	if _, err := scanInstallerTransactionRootsWithLimit(transactions, 1); err == nil || !strings.Contains(err.Error(), "credential without valid activation provenance") {
		t.Fatalf("unprovenanced credential did not fail closed: %v", err)
	}
	if _, err := os.Lstat(workspace.tokenPath()); err != nil {
		t.Fatalf("unprovenanced credential was deleted: %v", err)
	}
}

func TestScanInstallerTransactionRootsRejectsUnknownArtifactWithoutDeletingIt(t *testing.T) {
	requireElevatedBoundaryTest(t)
	transactions := protectedTransactionsRootForResumeTest(t)
	root := filepath.Join(transactions, strings.Repeat("8", 32))
	if err := createProtectedDirectory(root, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	unexpectedPath := filepath.Join(root, "unexpected-state.bin")
	if err := writeAdministratorOnlyAtomic(unexpectedPath, []byte("unknown protected state")); err != nil {
		t.Fatal(err)
	}

	if _, err := scanInstallerTransactionRootsWithLimit(transactions, 1); err == nil || !strings.Contains(err.Error(), "unknown artifact") {
		t.Fatalf("unknown journal-less artifact did not fail closed: %v", err)
	}
	if _, err := os.Lstat(unexpectedPath); err != nil {
		t.Fatalf("unknown artifact was deleted: %v", err)
	}
}

func TestFinalizeCommittedWorkspaceKeepsJournalWhileAntivirusHoldsStagedArtifact(t *testing.T) {
	requireElevatedBoundaryTest(t)
	tx, workspace, _ := committedActivationFixture(t, deviceTokenForTest(48), deviceTokenForTest(48))
	if err := writeAdministratorOnlyAtomic(workspace.StagedAgent, []byte("signed agent")); err != nil {
		t.Fatal(err)
	}
	if err := tx.retireCommittedActivationState(workspace); err != nil {
		t.Fatal(err)
	}
	if err := tx.discardBackups(); err != nil {
		t.Fatal(err)
	}

	handle := openRegularFileWithoutDeleteSharing(t, workspace.StagedAgent)
	if err := tx.finalizeCommittedWorkspace(workspace); err == nil {
		_ = windows.CloseHandle(handle)
		t.Fatal("antivirus-held staged artifact did not delay committed cleanup")
	}
	if _, err := os.Lstat(tx.journalPath); err != nil {
		_ = windows.CloseHandle(handle)
		t.Fatalf("committed journal was removed before the held artifact: %v", err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
	if err := tx.finalizeCommittedWorkspace(workspace); err != nil {
		t.Fatalf("committed cleanup did not resume after antivirus handle release: %v", err)
	}
}

func TestScanInstallerTransactionRootsRetriesJournalLessRootDeletionAfterAntivirusRelease(t *testing.T) {
	requireElevatedBoundaryTest(t)
	tx, workspace, _ := committedActivationFixture(t, deviceTokenForTest(49), deviceTokenForTest(49))
	if err := tx.retireCommittedActivationState(workspace); err != nil {
		t.Fatal(err)
	}
	if err := tx.discardBackups(); err != nil {
		t.Fatal(err)
	}

	handle, err := openDirectoryNoFollow(workspace.Root, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.finalizeCommittedWorkspace(workspace); err == nil {
		_ = windows.CloseHandle(handle)
		if _, statErr := os.Lstat(workspace.Root); !os.IsNotExist(statErr) {
			t.Fatalf("successful immediate cleanup left the transaction root behind: %v", statErr)
		}
		return
	}
	if _, err := os.Lstat(tx.journalPath); !os.IsNotExist(err) {
		_ = windows.CloseHandle(handle)
		t.Fatalf("journal was not the last workspace file removed: %v", err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}

	candidates, err := scanInstallerTransactionRootsWithLimit(tx.paths.Transactions, 1)
	if err != nil {
		t.Fatalf("journal-less antivirus cleanup retry failed: %v", err)
	}
	if len(candidates) != 0 {
		t.Fatalf("inert antivirus-held workspace became a retained candidate: %+v", candidates)
	}
	if _, err := os.Lstat(workspace.Root); !os.IsNotExist(err) {
		t.Fatalf("journal-less workspace survived the cleanup retry: %v", err)
	}
}

func openRegularFileWithoutDeleteSharing(t *testing.T, path string) windows.Handle {
	t.Helper()
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(
		pointer,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	return handle
}
