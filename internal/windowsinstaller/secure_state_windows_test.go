//go:build windows

package windowsinstaller

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
)

const testAdministratorFileAllAccess = windows.ACCESS_MASK(windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff)

func TestWriteAdministratorOnlyAtomicReplacesPermissiveFile(t *testing.T) {
	requireElevatedBoundaryTest(t)

	path := filepath.Join(t.TempDir(), "authorization.json")
	if err := os.WriteFile(path, []byte("old contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := applySDDL(path, windows.SE_FILE_OBJECT, "D:(A;;FA;;;WD)"); err != nil {
		t.Fatalf("make existing state permissive: %v", err)
	}

	want := []byte("new protected contents\n")
	if err := writeAdministratorOnlyAtomic(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("replacement contents = %q, want %q", got, want)
	}
	assertExactAdministratorOnlyFile(t, path)
}

func TestCreateProtectedDirectoryRejectsPreexistingUntrustedOwner(t *testing.T) {
	requireElevatedBoundaryTest(t)

	printerMSRoot := filepath.Join(t.TempDir(), "PrinterMS")
	if err := os.Mkdir(printerMSRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(
		printerMSRoot,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAdministratorOnlyOwner(descriptor); err == nil {
		t.Skip("test host creates temporary directories with an already-trusted owner")
	}
	target := filepath.Join(printerMSRoot, "Installer", "Transactions")
	if err := createProtectedDirectory(target, systemAdministratorsDirectorySDDL); err == nil {
		t.Fatal("pre-existing PrinterMS directory with an untrusted owner was accepted")
	}
	if _, err := os.Lstat(filepath.Join(printerMSRoot, "Installer")); !os.IsNotExist(err) {
		t.Fatalf("installer mutated the rejected tree: %v", err)
	}
}

func TestCreateProtectedDirectorySetsTrustedOwnerAndExactACL(t *testing.T) {
	requireElevatedBoundaryTest(t)

	target := filepath.Join(t.TempDir(), "PrinterMS", "Installer", "Transactions")
	if err := createProtectedDirectory(target, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(
		target,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAdministratorOnlyDirectoryDescriptor(descriptor, true, false); err != nil {
		t.Fatalf("new protected directory has an unsafe descriptor: %v", err)
	}
}

func TestAdministratorOnlyInstallerStateRoundTrips(t *testing.T) {
	requireElevatedBoundaryTest(t)

	t.Run("authorization", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), activationAuthorizationFile)
		store := fileAuthorizationStore{path: path}
		want := deviceauth.AuthorizationState{
			DeviceCode:      "dca_device_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 21)),
			UserCode:        "ABCD-EFGH",
			ExpiresAt:       time.Date(2026, time.August, 31, 12, 0, 0, 0, time.UTC),
			IntervalSeconds: 5,
		}
		if err := store.Save(want); err != nil {
			t.Fatal(err)
		}
		got, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("authorization state = %#v, want %#v", got, want)
		}
		assertExactAdministratorOnlyFile(t, path)
	})

	t.Run("resume", func(t *testing.T) {
		root := t.TempDir()
		ticket := "dca_install_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 22))
		release := ReleaseInfo{
			Version:     "v1.4.0",
			Channel:     ReleaseChannelProduction,
			ServerURL:   "https://api.printerms.com",
			AgentSHA256: strings.Repeat("ab", 32),
		}
		want := newActivationResumeRecord(ticket, release, time.Date(2026, time.August, 31, 12, 5, 0, 0, time.UTC))
		encoded, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, activationResumeFile)
		if err := writeAdministratorOnlyAtomic(path, append(encoded, '\n')); err != nil {
			t.Fatal(err)
		}
		got, err := loadActivationResumeRecord(root)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("resume record = %#v, want %#v", got, want)
		}
		assertExactAdministratorOnlyFile(t, path)
	})

	t.Run("journal", func(t *testing.T) {
		root := t.TempDir()
		nonce := strings.Repeat("d", 32)
		path := filepath.Join(root, commitJournalFile)
		tx := transaction{
			nonce:       nonce,
			journalPath: path,
			serviceSnapshots: map[string]*serviceSnapshot{
				CollectorServiceName: nil,
				RemovalServiceName:   nil,
				UpdateServiceName:    nil,
			},
			activationTokenHash: strings.Repeat("a", 64),
		}
		if err := tx.persistJournal(transactionPhasePrepared); err != nil {
			t.Fatal(err)
		}
		got, err := loadTransactionJournal(path, nonce, Paths{})
		if err != nil {
			t.Fatal(err)
		}
		if got.Schema != commitJournalSchema || got.Nonce != nonce || got.Phase != transactionPhasePrepared {
			t.Fatalf("journal identity = schema %d nonce %q phase %q", got.Schema, got.Nonce, got.Phase)
		}
		if got.ActivationTokenHash != tx.activationTokenHash || !reflect.DeepEqual(got.ServiceSnapshots, tx.serviceSnapshots) {
			t.Fatal("journal state did not round-trip")
		}
		assertExactAdministratorOnlyFile(t, path)
	})
}

func TestAdministratorOnlyDescriptorRequiresExactACLShape(t *testing.T) {
	testCases := []struct {
		name     string
		sddl     string
		validate func(*windows.SECURITY_DESCRIPTOR) error
		wantErr  bool
	}{
		{
			name: "file",
			sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyFileDescriptor(descriptor, true)
			},
		},
		{
			name: "directory",
			sddl: "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyDirectoryDescriptor(descriptor, true, false)
			},
		},
		{
			name: "anchor",
			sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyDirectoryDescriptor(descriptor, true, true)
			},
		},
		{
			name: "untrusted owner",
			sddl: "O:WDD:P(A;;FA;;;SY)(A;;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyFileDescriptor(descriptor, true)
			},
			wantErr: true,
		},
		{
			name: "inherited DACL",
			sddl: "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyFileDescriptor(descriptor, true)
			},
			wantErr: true,
		},
		{
			name: "unexpected SID",
			sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;WD)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyFileDescriptor(descriptor, true)
			},
			wantErr: true,
		},
		{
			name: "duplicate SID",
			sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;SY)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyFileDescriptor(descriptor, true)
			},
			wantErr: true,
		},
		{
			name: "extra ACE",
			sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyFileDescriptor(descriptor, true)
			},
			wantErr: true,
		},
		{
			name: "partial access",
			sddl: "O:BAD:P(A;;FR;;;SY)(A;;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyFileDescriptor(descriptor, true)
			},
			wantErr: true,
		},
		{
			name: "file inheritance flags",
			sddl: "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyFileDescriptor(descriptor, true)
			},
			wantErr: true,
		},
		{
			name: "strict directory missing inheritance flags",
			sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyDirectoryDescriptor(descriptor, true, false)
			},
			wantErr: true,
		},
		{
			name: "mixed directory and anchor flags",
			sddl: "O:BAD:P(A;;FA;;;SY)(A;OICI;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyDirectoryDescriptor(descriptor, true, true)
			},
			wantErr: true,
		},
		{
			name: "inherited ACE marker",
			sddl: "O:BAD:P(A;ID;FA;;;SY)(A;ID;FA;;;BA)",
			validate: func(descriptor *windows.SECURITY_DESCRIPTOR) error {
				return validateAdministratorOnlyFileDescriptor(descriptor, true)
			},
			wantErr: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			descriptor, err := windows.SecurityDescriptorFromString(testCase.sddl)
			if err != nil {
				t.Fatalf("parse test descriptor: %v", err)
			}
			err = testCase.validate(descriptor)
			if testCase.wantErr && err == nil {
				t.Fatal("unsafe descriptor was accepted")
			}
			if !testCase.wantErr && err != nil {
				t.Fatalf("valid descriptor was rejected: %v", err)
			}
		})
	}
}

func assertExactAdministratorOnlyFile(t *testing.T, path string) {
	t.Helper()
	descriptor, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("read administrator-only state security: %v", err)
	}
	assertExactAdministratorOnlyDescriptor(t, descriptor)
}

func assertExactAdministratorOnlyDescriptor(t *testing.T, descriptor *windows.SECURITY_DESCRIPTOR) {
	t.Helper()

	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	administratorsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		t.Fatalf("read administrator-only state owner: %v", err)
	}
	if owner == nil || (!windows.EqualSid(owner, systemSID) && !windows.EqualSid(owner, administratorsSID)) {
		t.Fatalf("administrator-only state owner = %v, want SYSTEM or Administrators", owner)
	}

	control, _, err := descriptor.Control()
	if err != nil {
		t.Fatalf("read administrator-only state descriptor control: %v", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("administrator-only state DACL inherits permissions")
	}

	dacl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatalf("read administrator-only state DACL: %v", err)
	}
	if dacl == nil {
		t.Fatal("administrator-only state has no DACL")
	}
	if dacl.AceCount != 2 {
		t.Fatalf("administrator-only state ACE count = %d, want 2", dacl.AceCount)
	}

	expectedSIDs := map[string]bool{
		systemSID.String():         false,
		administratorsSID.String(): false,
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			t.Fatalf("read administrator-only state ACE %d: %v", index, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("administrator-only state ACE %d type = %d, want allow", index, ace.Header.AceType)
		}
		if ace.Header.AceFlags != 0 {
			t.Fatalf("administrator-only state ACE %d flags = %#x, want 0", index, ace.Header.AceFlags)
		}
		if ace.Mask != testAdministratorFileAllAccess {
			t.Fatalf("administrator-only state ACE %d mask = %#x, want %#x", index, ace.Mask, testAdministratorFileAllAccess)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		seen, allowed := expectedSIDs[sid]
		if !allowed {
			t.Fatalf("administrator-only state grants access to unexpected SID %s", sid)
		}
		if seen {
			t.Fatalf("administrator-only state repeats SID %s", sid)
		}
		expectedSIDs[sid] = true
	}
	for sid, seen := range expectedSIDs {
		if !seen {
			t.Fatalf("administrator-only state is missing SID %s", sid)
		}
	}
}
