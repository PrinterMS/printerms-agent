//go:build windows

package windowsinstaller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRetireCommittedActivationStateRemovesOnlyMatchingWorkspaceCopy(t *testing.T) {
	requireElevatedBoundaryTest(t)
	tx, workspace, installedToken := committedActivationFixture(t, deviceTokenForTest(61), deviceTokenForTest(61))
	if err := tx.discardBackups(); err == nil {
		t.Fatal("committed journal was discarded before activation state retirement")
	}
	if _, err := os.Lstat(tx.journalPath); err != nil {
		t.Fatalf("journal was removed before activation state retirement: %v", err)
	}
	if err := tx.retireCommittedActivationState(workspace); err != nil {
		t.Fatal(err)
	}
	if err := tx.requireCommittedActivationRetired(); err != nil {
		t.Fatal(err)
	}
	if err := tx.discardBackups(); err != nil {
		t.Fatal(err)
	}
	if err := tx.finalizeCommittedWorkspace(workspace); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(tx.journalPath); !os.IsNotExist(err) {
		t.Fatalf("retired committed journal survived cleanup: %v", err)
	}
	if current, err := readFixedDeviceToken(tx.paths.DataDir); err != nil || current != installedToken {
		t.Fatalf("installed token changed: token=%q error=%v", current, err)
	}
	for _, path := range []string{workspace.tokenPath(), workspace.AuthorizationPath, workspace.ResumePath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("committed activation artifact survived at %s: %v", path, err)
		}
	}
}

func TestRetireCommittedActivationStateAcceptsLegitimateInstalledTokenRotation(t *testing.T) {
	requireElevatedBoundaryTest(t)
	installedToken := deviceTokenForTest(62)
	tx, workspace, _ := committedActivationFixture(t, installedToken, deviceTokenForTest(63))

	if err := tx.retireCommittedActivationState(workspace); err != nil {
		t.Fatalf("legitimate post-heartbeat token rotation blocked committed cleanup: %v", err)
	}
	if current, err := readFixedDeviceToken(tx.paths.DataDir); err != nil || current != installedToken {
		t.Fatalf("rotated installed token changed: token=%q error=%v", current, err)
	}
	for _, path := range []string{workspace.tokenPath(), workspace.AuthorizationPath, workspace.ResumePath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("retired activation artifact survived at %s: %v", path, err)
		}
	}
}

func TestRetireCommittedActivationStateRejectsTokenOutsideJournal(t *testing.T) {
	requireElevatedBoundaryTest(t)
	tx, workspace, _ := committedActivationFixture(t, deviceTokenForTest(64), deviceTokenForTest(65))
	tx.activationTokenHash = hashInstallerSecret(deviceTokenForTest(66))

	if err := tx.retireCommittedActivationState(workspace); err == nil {
		t.Fatal("activation token that did not match the committed journal was retired")
	}
	for _, path := range []string{workspace.tokenPath(), workspace.ResumePath} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("untrusted activation artifact was removed at %s: %v", path, err)
		}
	}
}

func committedActivationFixture(t *testing.T, installedToken, workspaceToken string) (*transaction, activationWorkspace, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "PrinterMS")
	installerRoot := filepath.Join(root, "Installer")
	transactions := filepath.Join(installerRoot, "Transactions")
	dataDir := filepath.Join(root, "Agent")
	nonce := strings.Repeat("e", 32)
	paths := Paths{
		DataDir:       dataDir,
		InstallerRoot: installerRoot,
		Transactions:  transactions,
	}
	if err := createProtectedDirectory(dataDir, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	installedTokenPath := filepath.Join(dataDir, "device_token")
	if err := writeAdministratorOnlyAtomic(installedTokenPath, []byte(installedToken)); err != nil {
		t.Fatal(err)
	}

	workspace := activationWorkspaceForRoot(filepath.Join(transactions, nonce))
	if err := createProtectedDirectory(workspace.StateDir, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	for path, contents := range map[string][]byte{
		workspace.tokenPath():       []byte(workspaceToken),
		workspace.ResumePath:        []byte("{}\n"),
		workspace.AuthorizationPath: []byte("{}\n"),
	} {
		if err := writeAdministratorOnlyAtomic(path, contents); err != nil {
			t.Fatal(err)
		}
	}
	tx := &transaction{
		paths:               paths,
		nonce:               nonce,
		journalPath:         filepath.Join(workspace.Root, commitJournalFile),
		committed:           true,
		activationTokenHash: hashInstallerSecret(workspaceToken),
	}
	if err := writeAdministratorOnlyAtomic(tx.journalPath, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	return tx, workspace, installedToken
}
