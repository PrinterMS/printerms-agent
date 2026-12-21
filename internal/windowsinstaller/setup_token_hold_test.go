package windowsinstaller

import (
	"os"
	"strings"
	"testing"
)

func functionSource(t *testing.T, file, signature string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	start := strings.Index(source, signature)
	if start < 0 {
		t.Fatalf("%s no longer contains %q; update this guard", file, signature)
	}
	end := strings.Index(source[start+1:], "\nfunc ")
	if end < 0 {
		return source[start:]
	}
	return source[start : start+1+end]
}

func TestUpgradeHoldsTokenProtectionBeforeTheNewBinaryIsWritten(t *testing.T) {
	body := functionSource(t, "install_commit_windows.go", "func (tx *transaction) commitFiles(")
	hold := strings.Index(body, "config.HoldTokenProtection(tx.paths.DataDir)")
	if hold < 0 {
		t.Fatal("commitFiles no longer holds token protection for an upgrade")
	}
	branch := strings.LastIndex(body[:hold], "if preserveState {")
	if branch < 0 || strings.Contains(body[branch:hold], "} else") {
		t.Fatal("the token protection hold is no longer inside the preserveState (upgrade) branch")
	}
	if write := strings.Index(body, "atomicfile.WritePrivate(tx.paths.AgentPath"); write < 0 || write < hold {
		t.Fatal("the new agent executable is written before token protection is held")
	}
}

func TestRollbackReleasesTheHoldOnlyAfterAFullRestore(t *testing.T) {
	body := functionSource(t, "install_backup_windows.go", "func (tx *transaction) rollback(")
	release := strings.Index(body, "config.ReleaseTokenProtectionHold(tx.paths.DataDir)")
	if release < 0 {
		t.Fatal("rollback no longer releases the token protection hold")
	}
	guard := strings.LastIndex(body[:release], "if len(rollbackErrors) == 0 {")
	if guard < 0 {
		t.Fatal("rollback releases the hold without first requiring a complete restore")
	}
	if restore := strings.Index(body, "tx.restoreServicesWithRestart("); restore < 0 || restore > release {
		t.Fatal("rollback releases the hold before the previous services are restored")
	}
}

func TestCommittedTransactionReleasesTheHold(t *testing.T) {
	body := functionSource(t, "transaction_commit_windows.go", "func (tx *transaction) finishCommittedTransaction(")
	release := strings.Index(body, "config.ReleaseTokenProtectionHold(tx.paths.DataDir)")
	if release < 0 {
		t.Fatal("finishCommittedTransaction no longer releases the token protection hold")
	}
	committed := strings.Index(body, "if !tx.committed {")
	if committed < 0 || committed > release {
		t.Fatal("the hold is released before the transaction is proven committed")
	}
}

func TestSetupMarksTheInstallationAsReadingProtectedTokens(t *testing.T) {
	body := functionSource(t, "install_commit_windows.go", "func (tx *transaction) commitFiles(")
	mark := strings.Index(body, "config.MarkSetupReadsProtectedToken(tx.paths.InstallDir)")
	if mark < 0 {
		t.Fatal("commitFiles no longer marks the installation as read by a protected-token Setup")
	}
	install := functionSource(t, "install_windows.go", "func Install(")
	staged := strings.Index(install, "stageRecoveryUninstaller(paths, release, verifiedSetup)")
	begin := strings.Index(install, "beginTransaction(paths, workspace, logger, upgrade)")
	if staged < 0 || begin < 0 || staged > begin {
		t.Fatal("the marker can be written before the maintenance copy it describes is staged")
	}
	if !strings.Contains(body, "\n\tif err := config.MarkSetupReadsProtectedToken(tx.paths.InstallDir)") {
		t.Fatal("the marker is no longer written for every installation; an upgrade installs the same Setup")
	}
	acl := functionSource(t, "install_commit_windows.go", "func (tx *transaction) applyFinalACLs(")
	if !strings.Contains(acl, "config.SetupReadsProtectedTokenPath(tx.paths.InstallDir)") {
		t.Fatal("applyFinalACLs no longer lets the collector read the Setup token marker")
	}
}
