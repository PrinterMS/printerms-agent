//go:build windows

package windowsmaintenance

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	maintenanceLockFile = "maintenance.lock"
	// ADR-0128
	maintenanceDirectorySDDL = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	maintenanceFileSDDL      = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
)

// ADR-0128
func AcquireMachineLock() (func(), error) {
	handle, err := acquireMachineLockHandle()
	if err != nil {
		return nil, err
	}
	return closeMachineLockHandles(handle), nil
}

// ADR-0128
func AcquireMachineLockForChildProcess() (release func(), childHandle windows.Handle, err error) {
	handle, err := acquireMachineLockHandle()
	if err != nil {
		return nil, 0, err
	}
	childHandle, err = duplicateInheritableHandle(handle)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, 0, fmt.Errorf("duplicate PrinterMS maintenance lock for child process: %w", err)
	}
	return closeMachineLockHandles(childHandle, handle), childHandle, nil
}

func acquireMachineLockHandle() (windows.Handle, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return 0, errors.New("PrinterMS maintenance lock requires an elevated process")
	}
	directory, err := protectedMaintenanceDirectory()
	if err != nil {
		return 0, err
	}
	if err := ensureProtectedDirectory(directory); err != nil {
		return 0, fmt.Errorf("protect PrinterMS maintenance directory: %w", err)
	}

	path := filepath.Join(directory, maintenanceLockFile)
	handle, err := openExclusiveProtectedFile(path)
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return 0, errors.New("another PrinterMS maintenance operation holds the machine lock")
	}
	if err != nil {
		return 0, fmt.Errorf("open protected PrinterMS maintenance lock: %w", err)
	}
	return handle, nil
}

func duplicateInheritableHandle(handle windows.Handle) (windows.Handle, error) {
	var duplicate windows.Handle
	err := windows.DuplicateHandle(
		windows.CurrentProcess(),
		handle,
		windows.CurrentProcess(),
		&duplicate,
		0,
		true,
		windows.DUPLICATE_SAME_ACCESS,
	)
	return duplicate, err
}

func closeMachineLockHandles(handles ...windows.Handle) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			for _, handle := range handles {
				if handle != 0 {
					_ = windows.CloseHandle(handle)
				}
			}
		})
	}
}

func protectedMaintenanceDirectory() (string, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", fmt.Errorf("resolve ProgramData: %w", err)
	}
	programData = filepath.Clean(strings.TrimSpace(programData))
	if !filepath.IsAbs(programData) || programData == filepath.VolumeName(programData)+string(filepath.Separator) {
		return "", errors.New("Windows returned an unsafe ProgramData path")
	}
	if err := requireRealDirectory(programData); err != nil {
		return "", fmt.Errorf("verify ProgramData: %w", err)
	}
	return filepath.Join(programData, "PrinterMS", "Installer"), nil
}

func ensureProtectedDirectory(directory string) error {
	programData := filepath.Dir(filepath.Dir(directory))
	expected := filepath.Join(programData, "PrinterMS", "Installer")
	if !strings.EqualFold(filepath.Clean(directory), filepath.Clean(expected)) {
		return errors.New("maintenance directory is outside the fixed PrinterMS machine path")
	}
	for _, current := range []string{filepath.Join(programData, "PrinterMS"), expected} {
		if err := createDirectoryWithSecurity(current, maintenanceDirectorySDDL); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return err
		}
		if err := requireRealDirectory(current); err != nil {
			return err
		}
		if err := applyProtectedSecurityByName(current, maintenanceDirectorySDDL); err != nil {
			return err
		}
	}
	return nil
}

func createDirectoryWithSecurity(path, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	return windows.CreateDirectory(pointer, &attributes)
}

func requireRealDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("maintenance path is not a real directory")
	}
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes, err := windows.GetFileAttributes(pointer)
	if err != nil || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("maintenance path is a reparse point or cannot be verified")
	}
	return nil
}

func openExclusiveProtectedFile(path string) (windows.Handle, error) {
	descriptor, err := windows.SecurityDescriptorFromString(maintenanceFileSDDL)
	if err != nil {
		return 0, err
	}
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	attributes := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	handle, err := windows.CreateFile(
		pointer,
		windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER,
		0,
		&attributes,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, err
	}
	valid := false
	defer func() {
		if !valid {
			_ = windows.CloseHandle(handle)
		}
	}()
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &information); err != nil {
		return 0, err
	}
	if information.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return 0, errors.New("maintenance lock is not a regular no-follow file")
	}
	if err := applyProtectedSecurity(handle, maintenanceFileSDDL); err != nil {
		return 0, err
	}
	valid = true
	return handle, nil
}

const protectedSecurityInformation = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION

func applyProtectedSecurityByName(path, sddl string) error {
	owner, group, dacl, err := protectedSecurity(sddl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, protectedSecurityInformation, owner, group, dacl, nil)
}

func applyProtectedSecurity(handle windows.Handle, sddl string) error {
	owner, group, dacl, err := protectedSecurity(sddl)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, protectedSecurityInformation, owner, group, dacl, nil)
}

func protectedSecurity(sddl string) (*windows.SID, *windows.SID, *windows.ACL, error) {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, nil, nil, err
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return nil, nil, nil, errors.New("protected security descriptor has no owner")
	}
	group, _, err := descriptor.Group()
	if err != nil || group == nil {
		return nil, nil, nil, errors.New("protected security descriptor has no group")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return nil, nil, nil, errors.New("protected security descriptor has no DACL")
	}
	return owner, group, dacl, nil
}
