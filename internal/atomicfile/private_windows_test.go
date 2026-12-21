//go:build windows

package atomicfile

import (
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	testAdministratorOnlyFileSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	testFileAllAccess             = windows.ACCESS_MASK(windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff)
)

func TestCreatePrivateTempWithWindowsSDDLSecuresOpenHandle(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("administrator-owned temporary state requires an elevated Windows test token")
	}

	file, err := CreatePrivateTempWithWindowsSDDL(t.TempDir(), ".state-", testAdministratorOnlyFileSDDL)
	if err != nil {
		t.Fatal(err)
	}
	path := file.Name()
	defer func() {
		_ = file.Close()
		_ = os.Remove(path)
	}()

	descriptor, err := windows.GetSecurityInfo(
		windows.Handle(file.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("inspect temporary state through its open handle: %v", err)
	}
	assertExactAdministratorOnlyFileDescriptor(t, descriptor)

	if _, err := file.Write([]byte("protected while open")); err != nil {
		t.Fatalf("write through secured handle: %v", err)
	}
}

func assertExactAdministratorOnlyFileDescriptor(t *testing.T, descriptor *windows.SECURITY_DESCRIPTOR) {
	t.Helper()

	administratorsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		t.Fatalf("read temporary state owner: %v", err)
	}
	if owner == nil || !windows.EqualSid(owner, administratorsSID) {
		t.Fatalf("temporary state owner = %v, want Administrators", owner)
	}

	control, _, err := descriptor.Control()
	if err != nil {
		t.Fatalf("read temporary state descriptor control: %v", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("temporary state DACL inherits permissions")
	}

	dacl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatalf("read temporary state DACL: %v", err)
	}
	if dacl == nil {
		t.Fatal("temporary state has no DACL")
	}
	if dacl.AceCount != 2 {
		t.Fatalf("temporary state ACE count = %d, want 2", dacl.AceCount)
	}

	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	expectedSIDs := map[string]bool{
		systemSID.String():         false,
		administratorsSID.String(): false,
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			t.Fatalf("read temporary state ACE %d: %v", index, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("temporary state ACE %d type = %d, want allow", index, ace.Header.AceType)
		}
		if ace.Header.AceFlags != 0 {
			t.Fatalf("temporary state ACE %d flags = %#x, want 0", index, ace.Header.AceFlags)
		}
		if ace.Mask != testFileAllAccess {
			t.Fatalf("temporary state ACE %d mask = %#x, want %#x", index, ace.Mask, testFileAllAccess)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		seen, allowed := expectedSIDs[sid]
		if !allowed {
			t.Fatalf("temporary state grants access to unexpected SID %s", sid)
		}
		if seen {
			t.Fatalf("temporary state repeats SID %s", sid)
		}
		expectedSIDs[sid] = true
	}
	for sid, seen := range expectedSIDs {
		if !seen {
			t.Fatalf("temporary state is missing SID %s", sid)
		}
	}
}
