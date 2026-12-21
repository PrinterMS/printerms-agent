//go:build windows

package windowsinstaller

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPreservedTokenSecurityRoundTripsThroughJournal(t *testing.T) {
	requireElevatedBoundaryTest(t)

	root := t.TempDir()
	nonce := strings.Repeat("9", 32)
	security := securitySnapshotForTest(t, "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	tx := transaction{
		nonce:                  nonce,
		journalPath:            filepath.Join(root, commitJournalFile),
		hadDataDir:             true,
		dataDirSecurity:        security,
		preserveIdentity:       true,
		preservedIdentityHash:  strings.Repeat("a", 64),
		preservedTokenSecurity: security,
		serviceSnapshots: map[string]*serviceSnapshot{
			CollectorServiceName: nil,
			RemovalServiceName:   nil,
			UpdateServiceName:    nil,
		},
	}
	if err := tx.persistJournal(transactionPhasePrepared); err != nil {
		t.Fatal(err)
	}
	journal, err := loadTransactionJournal(tx.journalPath, nonce, Paths{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(journal.PreservedTokenSecurity, security) {
		t.Fatalf("preserved token security = %#v, want %#v", journal.PreservedTokenSecurity, security)
	}
	if _, err := os.Lstat(tx.journalPath); err != nil {
		t.Fatalf("security journal disappeared: %v", err)
	}
}

func TestNamedSecuritySnapshotRestoresExactOwnerGroupDACLAndProtection(t *testing.T) {
	requireElevatedBoundaryTest(t)

	path := t.TempDir()
	original, err := captureNamedSecurity(path, windows.SE_FILE_OBJECT)
	if err != nil {
		t.Fatal(err)
	}
	if original.Protected {
		t.Skip("temporary directory does not expose the unprotected-DACL rollback case")
	}
	mutated, err := windows.SecurityDescriptorFromString(
		"O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
	)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := mutated.Owner()
	if err != nil {
		t.Fatal(err)
	}
	group, _, err := mutated.Group()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := mutated.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := withRestorePrivilege(func() error {
		return windows.SetNamedSecurityInfo(
			path,
			windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			owner,
			group,
			dacl,
			nil,
		)
	}); err != nil {
		t.Fatalf("mutate security before rollback: %v", err)
	}

	changed, err := captureNamedSecurity(path, windows.SE_FILE_OBJECT)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(changed, original) || !changed.Protected {
		t.Fatal("test mutation did not change the captured owner/group/DACL boundary")
	}
	if err := applyNamedSecurity(path, windows.SE_FILE_OBJECT, original); err != nil {
		t.Fatalf("restore exact security snapshot: %v", err)
	}
	restored, err := captureNamedSecurity(path, windows.SE_FILE_OBJECT)
	if err != nil {
		t.Fatal(err)
	}
	if !namedSecuritySnapshotsEquivalent(restored, original) {
		t.Fatalf("restored security = %#v, want %#v", restored, original)
	}
}

func TestPrepareDirectoryForAdministrativeRenameHandlesSystemOnlyLegacyDirectory(t *testing.T) {
	requireElevatedBoundaryTest(t)

	root := t.TempDir()
	legacy := filepath.Join(root, "Agent")
	backup := filepath.Join(root, "Agent.rollback")
	if err := os.Mkdir(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, path := range []string{legacy, backup} {
			if _, err := os.Lstat(path); err == nil {
				_ = withRestorePrivilege(func() error {
					return applySDDL(path, windows.SE_FILE_OBJECT, systemAdministratorsDirectorySDDL)
				})
			}
		}
	})
	if err := withRestorePrivilege(func() error {
		return applySDDL(legacy, windows.SE_FILE_OBJECT, "O:SYD:P(A;OICI;FA;;;SY)")
	}); err != nil {
		t.Fatalf("protect legacy directory as SYSTEM-only: %v", err)
	}

	if err := prepareDirectoryForAdministrativeRename(legacy); err != nil {
		t.Fatalf("prepare SYSTEM-only legacy directory: %v", err)
	}
	if err := os.Rename(legacy, backup); err != nil {
		t.Fatalf("rename prepared SYSTEM-only legacy directory: %v", err)
	}
	if _, err := os.Lstat(backup); err != nil {
		t.Fatalf("renamed legacy directory is unavailable: %v", err)
	}
}

func TestNamedSecuritySnapshotEquivalenceIgnoresOnlyAutoInheritedMetadata(t *testing.T) {
	base := &namedSecuritySnapshot{
		SDDL:      "O:BAG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
		Protected: false,
	}
	autoInherited := &namedSecuritySnapshot{
		SDDL:      "O:BAG:SYD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
		Protected: false,
	}
	if !namedSecuritySnapshotsEquivalent(base, autoInherited) {
		t.Fatal("automatic inheritance metadata changed semantic ACL equality")
	}
	differentACL := &namedSecuritySnapshot{
		SDDL:      "O:BAG:SYD:AI(A;OICI;FA;;;SY)",
		Protected: false,
	}
	if namedSecuritySnapshotsEquivalent(base, differentACL) {
		t.Fatal("different DACL ACEs were accepted as equivalent")
	}
	protected := *autoInherited
	protected.Protected = true
	if namedSecuritySnapshotsEquivalent(base, &protected) {
		t.Fatal("different DACL protection was accepted as equivalent")
	}
}

func TestValidateJournalSecuritySnapshotsFailsClosed(t *testing.T) {
	validSecurity := securitySnapshotForTest(t, "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	validServices := map[string]*serviceSnapshot{
		CollectorServiceName: nil,
		RemovalServiceName:   nil,
		UpdateServiceName:    nil,
	}
	validPreserved := transactionJournal{
		HadDataDir:             true,
		DataDirSecurity:        validSecurity,
		PreserveIdentity:       true,
		PreservedTokenSecurity: validSecurity,
		ServiceSnapshots:       validServices,
	}
	if err := validateJournalSecuritySnapshots(validPreserved); err != nil {
		t.Fatalf("valid preserved-security journal rejected: %v", err)
	}

	testCases := []struct {
		name    string
		journal transactionJournal
	}{
		{
			name: "missing previous install directory security",
			journal: transactionJournal{
				HadInstallDir: true, ServiceSnapshots: validServices,
			},
		},
		{
			name: "missing previous state directory security",
			journal: transactionJournal{
				HadDataDir: true, ServiceSnapshots: validServices,
			},
		},
		{
			name: "missing preserved token security",
			journal: transactionJournal{
				HadDataDir: true, DataDirSecurity: validSecurity,
				PreserveIdentity: true, ServiceSnapshots: validServices,
			},
		},
		{
			name: "fresh install carries preserved token security",
			journal: transactionJournal{
				PreservedTokenSecurity: validSecurity, ServiceSnapshots: validServices,
			},
		},
		{
			name: "existing service has no security snapshot",
			journal: transactionJournal{
				ServiceSnapshots: map[string]*serviceSnapshot{
					CollectorServiceName: {}, RemovalServiceName: nil, UpdateServiceName: nil,
				},
			},
		},
		{
			name: "snapshot protection disagrees with SDDL",
			journal: transactionJournal{
				HadInstallDir: true,
				InstallDirSecurity: &namedSecuritySnapshot{
					SDDL: validSecurity.SDDL, Protected: !validSecurity.Protected,
				},
				ServiceSnapshots: validServices,
			},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if err := validateJournalSecuritySnapshots(testCase.journal); err == nil {
				t.Fatal("invalid security journal was accepted")
			}
		})
	}
}

func TestValidateNamedSecuritySnapshotRequiresOwnerAndDACL(t *testing.T) {
	for _, sddl := range []string{
		"D:P(A;;FA;;;SY)",
		"O:BAD:NO_ACCESS_CONTROL",
		"O:BAD:P(A;;FA;;;SY)\nO:SY",
	} {
		t.Run(strings.ReplaceAll(sddl, " ", "_"), func(t *testing.T) {
			if err := validateNamedSecuritySnapshot(&namedSecuritySnapshot{SDDL: sddl, Protected: true}); err == nil {
				t.Fatalf("invalid security snapshot %q was accepted", sddl)
			}
		})
	}
}

func securitySnapshotForTest(t *testing.T, sddl string) *namedSecuritySnapshot {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := descriptor.Control()
	if err != nil {
		t.Fatal(err)
	}
	return &namedSecuritySnapshot{
		SDDL:      descriptor.String(),
		Protected: control&windows.SE_DACL_PROTECTED != 0,
	}
}
