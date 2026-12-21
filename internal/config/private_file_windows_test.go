//go:build windows

package config

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func assertPrivateFilePermissions(t *testing.T, path string) {
	t.Helper()
	descriptor, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("read private file ACL: %v", err)
	}
	control, _, err := descriptor.Control()
	if err != nil {
		t.Fatalf("read private file ACL control: %v", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("private file DACL inherits permissions")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatalf("read private file DACL: %v", err)
	}

	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("create SYSTEM SID: %v", err)
	}
	administratorsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("create Administrators SID: %v", err)
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("read current identity SID: %v", err)
	}
	allowedSIDs := []*windows.SID{systemSID, administratorsSID, tokenUser.User.Sid}
	found := make([]bool, len(allowedSIDs))
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			t.Fatalf("read private file ACE %d: %v", index, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("private file ACE %d has unexpected type %d", index, ace.Header.AceType)
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		matched := false
		for allowedIndex, allowedSID := range allowedSIDs {
			if windows.EqualSid(aceSID, allowedSID) {
				found[allowedIndex] = true
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("private file grants access to unexpected SID %s", aceSID.String())
		}
	}
	for index, present := range found {
		if !present {
			t.Fatalf("private file ACL is missing required SID %s", allowedSIDs[index].String())
		}
	}
}
