//go:build windows

package atomicfile

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const privateCreationAttempts = 8

func CreatePrivateTemp(directory, prefix string) (*os.File, error) {
	descriptor, err := privateWindowsSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	return createTemporaryWindowsFile(directory, prefix, descriptor)
}

// ADR-0096
const readableWindowsSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;BU)"

func createReadableTemporaryFile(directory, prefix string) (*os.File, error) {
	return CreatePrivateTempWithWindowsSDDL(directory, prefix, readableWindowsSDDL)
}

// ADR-0096
func CreatePrivateTempWithWindowsSDDL(directory, prefix, sddl string) (*os.File, error) {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build Windows temporary file ACL: %w", err)
	}
	return createTemporaryWindowsFile(directory, prefix, descriptor)
}

func createTemporaryWindowsFile(directory, prefix string, descriptor *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	for attempt := 0; attempt < privateCreationAttempts; attempt++ {
		randomBytes := make([]byte, 16)
		if _, err := rand.Read(randomBytes); err != nil {
			return nil, fmt.Errorf("generate private file name: %w", err)
		}
		path := filepath.Join(directory, prefix+hex.EncodeToString(randomBytes))
		file, err := createWindowsFile(path, descriptor, 0)
		if err == windows.ERROR_FILE_EXISTS || err == windows.ERROR_ALREADY_EXISTS {
			continue
		}
		return file, err
	}
	return nil, fmt.Errorf("create unique private file after %d attempts", privateCreationAttempts)
}

func CreatePrivateExclusive(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return createPrivateWindowsFile(path, 0)
}

func CreatePrivateExclusiveReadable(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return createPrivateWindowsFile(path, windows.FILE_SHARE_READ)
}

func createPrivateWindowsFile(path string, share uint32) (*os.File, error) {
	securityDescriptor, err := privateWindowsSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	return createWindowsFile(path, securityDescriptor, share)
}

func createWindowsFile(path string, securityDescriptor *windows.SECURITY_DESCRIPTOR, share uint32) (*os.File, error) {
	if securityDescriptor == nil {
		return nil, fmt.Errorf("Windows file security descriptor is missing")
	}
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	attributes := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: securityDescriptor,
	}
	handle, err := windows.CreateFile(
		pathPointer,
		windows.GENERIC_WRITE,
		share,
		attributes,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("open private Windows file handle")
	}
	return file, nil
}

func privateWindowsSecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("resolve current Windows identity: %w", err)
	}
	currentSID := tokenUser.User.Sid.String()
	if currentSID == "" {
		return nil, fmt.Errorf("resolve current Windows identity SID")
	}
	descriptor, err := windows.SecurityDescriptorFromString(
		"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + currentSID + ")",
	)
	if err != nil {
		return nil, fmt.Errorf("build private Windows file ACL: %w", err)
	}
	return descriptor, nil
}

func ValidatePrivate(path string) error {
	descriptor, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("read private file ACL: %w", err)
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("private file DACL is not protected")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("read private file DACL: %w", err)
	}
	allowed, err := privateWindowsSIDs()
	if err != nil {
		return err
	}
	found := make(map[string]bool, len(allowed))
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return fmt.Errorf("read private file ACE %d: %w", index, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("private file ACE %d has unexpected type %d", index, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if _, ok := allowed[sid]; !ok {
			return fmt.Errorf("private file grants access to unexpected SID %s", sid)
		}
		found[sid] = true
	}
	for sid := range allowed {
		if !found[sid] {
			return fmt.Errorf("private file ACL is missing required SID %s", sid)
		}
	}
	return nil
}

func privateWindowsSIDs() (map[string]struct{}, error) {
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	administratorsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return map[string]struct{}{
		systemSID.String():          {},
		administratorsSID.String():  {},
		tokenUser.User.Sid.String(): {},
	}, nil
}
