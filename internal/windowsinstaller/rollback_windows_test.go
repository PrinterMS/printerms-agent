//go:build windows

package windowsinstaller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreparedDirectoryRollbackRecoversAfterFinalRenameCrash(t *testing.T) {
	requireElevatedBoundaryTest(t)

	root := t.TempDir()
	nonce := strings.Repeat("a", 32)
	workspace := filepath.Join(root, "PrinterMS", "Installer", "Transactions", nonce)
	if err := createProtectedDirectory(workspace, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "PrinterMS", "Agent")
	if err := createProtectedDirectory(target, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	priorMarker := filepath.Join(target, "prior-installation.txt")
	if err := os.WriteFile(priorMarker, []byte("prior"), 0o600); err != nil {
		t.Fatal(err)
	}
	security, exists, err := captureDirectorySecurity(target)
	if err != nil || !exists {
		t.Fatalf("capture prior directory security: exists=%t err=%v", exists, err)
	}

	backup := target + ".printerms-rollback-" + nonce
	restoring := rollbackRestoringPath(backup)
	if err := os.Rename(target, restoring); err != nil {
		t.Fatal(err)
	}
	tx := transaction{
		nonce:                nonce,
		journalPath:          filepath.Join(workspace, commitJournalFile),
		hadInstallDir:        true,
		createdInstallDir:    true,
		installDirSecurity:   security,
		installRollbackState: rollbackDirectoryPrepared,
		serviceSnapshots: map[string]*serviceSnapshot{
			CollectorServiceName: nil,
			RemovalServiceName:   nil,
			UpdateServiceName:    nil,
		},
		activationTokenHash: strings.Repeat("b", 64),
	}
	if err := tx.persistJournal(transactionPhaseRollback); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(restoring, target); err != nil {
		t.Fatal(err)
	}

	journal, err := loadTransactionJournal(tx.journalPath, nonce, Paths{})
	if err != nil {
		t.Fatal(err)
	}
	recovered := transaction{
		nonce:                nonce,
		journalPath:          tx.journalPath,
		hadInstallDir:        true,
		createdInstallDir:    true,
		installDirSecurity:   journal.InstallDirSecurity,
		installRollbackState: journal.InstallRollbackState,
		serviceSnapshots:     journal.ServiceSnapshots,
		activationTokenHash:  journal.ActivationTokenHash,
	}
	plan := rollbackDirectoryPlan{
		name: "install", target: target, backup: backup,
		hadPrevious: true, replacementCreated: true,
		security: security, state: &recovered.installRollbackState,
	}
	if err := recovered.restoreTransactionDirectory(plan); err != nil {
		t.Fatal(err)
	}
	if err := recovered.restoreTransactionDirectory(plan); err != nil {
		t.Fatalf("idempotent restored-state retry failed: %v", err)
	}
	if got, err := os.ReadFile(priorMarker); err != nil || string(got) != "prior" {
		t.Fatalf("restored prior installation was changed: contents=%q err=%v", got, err)
	}
	if recovered.installRollbackState != rollbackDirectoryRestored {
		t.Fatalf("rollback state = %q, want %q", recovered.installRollbackState, rollbackDirectoryRestored)
	}
}

func TestPreparedDirectoryRollbackFailsClosedOnAmbiguousPaths(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "PrinterMS", "Agent")
	backup := target + ".printerms-rollback-" + strings.Repeat("c", 32)
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rollbackRestoringPath(backup), 0o700); err != nil {
		t.Fatal(err)
	}
	state := rollbackDirectoryPrepared
	plan := rollbackDirectoryPlan{
		name: "install", target: target, backup: backup,
		hadPrevious: true, replacementCreated: true, state: &state,
	}

	if err := (&transaction{}).restoreTransactionDirectory(plan); err == nil {
		t.Fatal("ambiguous target and restoring paths were accepted")
	}
	for _, path := range []string{target, rollbackRestoringPath(backup)} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("fail-closed rollback changed %s: %v", path, err)
		}
	}
}
