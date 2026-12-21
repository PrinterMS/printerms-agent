//go:build windows

package windowsinstaller

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestCommittedOrphanStateMovesToProtectedQuarantineIdempotently(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("protected quarantine test requires an elevated Windows token")
	}

	printerMSRoot := filepath.Join(t.TempDir(), "PrinterMS")
	installerRoot := filepath.Join(printerMSRoot, "Installer")
	nonce := strings.Repeat("b", 32)
	backupDataDir := filepath.Join(printerMSRoot, "Agent.printerms-rollback-"+nonce)
	if err := createProtectedDirectory(backupDataDir, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(backupDataDir, "device_token")
	if err := os.WriteFile(tokenPath, []byte("old-orphan-state"), 0o600); err != nil {
		t.Fatal(err)
	}
	tx := transaction{
		paths: Paths{
			InstallerRoot: installerRoot,
			Quarantine:    filepath.Join(installerRoot, "Quarantine"),
		},
		nonce:              nonce,
		backupDataDir:      backupDataDir,
		hadDataDir:         true,
		createdDataDir:     true,
		quarantineOldState: true,
		committed:          true,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if err := tx.quarantineUnprovenancedState(logger); err != nil {
		t.Fatal(err)
	}
	if err := tx.quarantineUnprovenancedState(logger); err != nil {
		t.Fatalf("idempotent quarantine recovery failed: %v", err)
	}
	if err := tx.requireQuarantinedState(); err != nil {
		t.Fatal(err)
	}
	destination, err := quarantineStatePath(tx.paths, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(backupDataDir); !os.IsNotExist(err) {
		t.Fatalf("rollback source survived quarantine: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(destination, "device_token")); err != nil || string(raw) != "old-orphan-state" {
		t.Fatalf("quarantined state = %q, error %v", raw, err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(destination, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAdministratorOnlyDirectoryDescriptor(descriptor, true, false); err != nil {
		t.Fatalf("quarantine ACL is not administrator-only: %v", err)
	}
	quarantinedToken := filepath.Join(destination, "device_token")
	tokenDescriptor, err := windows.GetNamedSecurityInfo(quarantinedToken, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAdministratorOnlyFileDescriptor(tokenDescriptor, true); err != nil {
		t.Fatalf("quarantined token ACL or owner is not trusted: %v", err)
	}
	present, err := protectedQuarantineHasEntries(tx.paths.Quarantine)
	if err != nil || !present {
		t.Fatalf("nested protected quarantine = present %t, error %v", present, err)
	}
	if err := applySDDL(quarantinedToken, windows.SE_FILE_OBJECT, "D:P(A;;FA;;;WD)"); err != nil {
		t.Fatal(err)
	}
	if err := tx.requireQuarantinedState(); err == nil {
		t.Fatal("committed cleanup accepted a permissive quarantined token ACL")
	}
	if err := os.Remove(quarantinedToken); err != nil {
		t.Fatal(err)
	}
	if err := writeAdministratorOnlyAtomic(quarantinedToken, []byte("old-orphan-state")); err != nil {
		t.Fatal(err)
	}
	if err := tx.discardBackups(); err != nil {
		t.Fatalf("committed cleanup rejected completed quarantine: %v", err)
	}
}

func TestProtectedQuarantinePresenceIsReported(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("protected quarantine test requires an elevated Windows token")
	}

	path := filepath.Join(t.TempDir(), "PrinterMS", "Installer", "Quarantine")
	present, err := protectedQuarantineHasEntries(path)
	if err != nil || present {
		t.Fatalf("missing quarantine = present %t, error %v", present, err)
	}
	if err := createProtectedDirectory(path, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	present, err = protectedQuarantineHasEntries(path)
	if err != nil || present {
		t.Fatalf("empty quarantine = present %t, error %v", present, err)
	}
	if err := writeAdministratorOnlyAtomic(filepath.Join(path, "legacy-device_token"), []byte("unprovenanced-state")); err != nil {
		t.Fatal(err)
	}
	present, err = protectedQuarantineHasEntries(path)
	if err != nil || !present {
		t.Fatalf("non-empty quarantine = present %t, error %v", present, err)
	}
}
