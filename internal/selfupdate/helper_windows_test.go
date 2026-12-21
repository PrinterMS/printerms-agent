//go:build windows

package selfupdate

import (
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestTransactionDigestsMustBeLowercaseSHA256Hex(t *testing.T) {
	if !isLowerHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 64) {
		t.Fatal("valid lowercase SHA-256 was rejected")
	}
	for _, invalid := range []string{"", "abc", "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"} {
		if isLowerHex(invalid, 64) {
			t.Fatalf("invalid SHA-256 %q was accepted", invalid)
		}
	}
}

func TestWindowsDetachedUpdaterInheritsMaintenanceLock(t *testing.T) {
	childLockHandle := windows.Handle(0x1234)
	attributes := windowsDetachedUpdateProcessAttributes(childLockHandle)

	if !attributes.HideWindow {
		t.Fatal("detached Windows updater is not hidden")
	}
	if attributes.CreationFlags != windowsDetachedProcess|windowsCreateNoWindow {
		t.Fatalf("unexpected detached updater creation flags %#x", attributes.CreationFlags)
	}
	if attributes.NoInheritHandles {
		t.Fatal("detached Windows updater disables maintenance-lock inheritance")
	}
	if len(attributes.AdditionalInheritedHandles) != 1 || attributes.AdditionalInheritedHandles[0] != syscall.Handle(childLockHandle) {
		t.Fatalf("detached Windows updater did not receive the maintenance lock: %#v", attributes.AdditionalInheritedHandles)
	}
}

func TestTrustedWindowsUpdateOwnerAcceptsOnlySystemAndAdministrators(t *testing.T) {
	for sid, want := range map[string]bool{
		"S-1-5-18":     true,
		"S-1-5-32-544": true,
		"S-1-5-32-545": false,
		"S-1-5-11":     false,
		"S-1-1-0":      false,
		"S-1-5-21-1004336348-1177238915-682003330-1001": false,
	} {
		parsed, err := windows.StringToSid(sid)
		if err != nil {
			t.Fatalf("StringToSid(%s) error = %v", sid, err)
		}
		if got := trustedWindowsUpdateOwner(parsed); got != want {
			t.Fatalf("trustedWindowsUpdateOwner(%s) = %v, want %v", sid, got, want)
		}
	}
	if trustedWindowsUpdateOwner(nil) {
		t.Fatal("a missing owner was trusted")
	}
}

func TestValidateWindowsUpdateDirectoryOwnerRejectsUserOwnedDirectory(t *testing.T) {
	directory := t.TempDir()
	descriptor, err := windows.GetNamedSecurityInfo(directory, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo() error = %v", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		t.Fatalf("Owner() error = %v", err)
	}
	if trustedWindowsUpdateOwner(owner) {
		t.Skip("test process creates directories owned by SYSTEM or Administrators")
	}
	if err := validateWindowsUpdateDirectoryOwner(directory); err == nil {
		t.Fatal("user-owned update directory was accepted")
	}
}
