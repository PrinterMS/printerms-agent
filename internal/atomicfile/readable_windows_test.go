//go:build windows

package atomicfile

import (
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWriteReadableGrantsUsersReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	if err := WriteReadable(path, []byte("{}")); err != nil {
		t.Fatalf("WriteReadable() error = %v", err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("read status file security: %v", err)
	}
	control, _, err := descriptor.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("status file DACL inherits permissions")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("read status file DACL: %v", err)
	}
	allowed := map[string]bool{}
	for _, known := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid, windows.WinCreatorOwnerRightsSid} {
		sid, err := windows.CreateWellKnownSid(known)
		if err != nil {
			t.Fatal(err)
		}
		allowed[sid.String()] = true
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	const writeRights = windows.ACCESS_MASK(windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL)
	usersSeen := false
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			t.Fatalf("read status file ACE %d: %v", index, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("status file ACE %d type = %d, want allow", index, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if sid == users.String() {
			usersSeen = true
			if ace.Mask&writeRights != 0 || ace.Mask&(windows.FILE_READ_DATA|windows.GENERIC_READ) == 0 {
				t.Fatalf("Users mask = %#x, want read without write", ace.Mask)
			}
			continue
		}
		if !allowed[sid] {
			t.Fatalf("status file grants access to unexpected SID %s", sid)
		}
	}
	if !usersSeen {
		t.Fatal("status file does not grant Users read")
	}
}
