//go:build windows

package windowsinstaller

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/winfs"
)

// ADR-0124
func writeAdministratorOnlyAtomic(path string, contents []byte) error {
	if path == "" {
		return errors.New("administrator-only state path is empty")
	}
	directory := filepath.Dir(path)
	info, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect administrator-only state directory: %w", err)
	}
	if !isDirectDirectory(info, directory) {
		return errors.New("administrator-only state directory is unsafe")
	}
	file, err := atomicfile.CreatePrivateTempWithWindowsSDDL(directory, "."+filepath.Base(path)+".admin-tmp-", systemAdministratorsFileSDDL)
	if err != nil {
		return fmt.Errorf("create administrator-only temporary state: %w", err)
	}
	temporaryPath := file.Name()
	removeTemporary := true
	defer func() {
		_ = file.Close()
		if removeTemporary {
			_ = os.Remove(temporaryPath)
		}
	}()
	descriptor, err := windows.GetSecurityInfo(
		windows.Handle(file.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect administrator-only temporary state: %w", err)
	}
	if err := validateAdministratorOnlyFileDescriptor(descriptor, true); err != nil {
		return fmt.Errorf("validate administrator-only temporary state: %w", err)
	}
	if _, err := file.Write(contents); err != nil {
		return fmt.Errorf("write administrator-only temporary state: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync administrator-only temporary state: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close administrator-only temporary state: %w", err)
	}
	if err := winfs.Replace(temporaryPath, path); err != nil {
		return fmt.Errorf("replace administrator-only state: %w", err)
	}
	removeTemporary = false
	if err := validateAdministratorOnlyFile(path); err != nil {
		return fmt.Errorf("validate administrator-only replacement: %w", err)
	}
	return nil
}
