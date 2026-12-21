//go:build windows

package windowslayout

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/PrinterMS/printerms-agent/internal/winfs"
	"golang.org/x/sys/windows/registry"
)

const (
	retiredSuffix    = ".old"
	trayRunValueName = "PrinterMS Agent Tray"
	runKeyPath       = `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
)

func SetTrayRunValue(programFiles string) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, runKeyPath, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer key.Close() //nolint:errcheck // value already written or failed
	return key.SetStringValue(trayRunValueName, trayRunCommand(programFiles))
}

func deleteTrayRunValue() error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, runKeyPath, registry.SET_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close() //nolint:errcheck // value already deleted or failed
	if err := key.DeleteValue(trayRunValueName); err != nil && !errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return err
	}
	return nil
}

// ADR-0128
func RetireFile(path string) error {
	err := os.Remove(path)
	if err == nil || os.IsNotExist(err) {
		return nil
	}
	random := make([]byte, 8)
	if _, randomErr := rand.Read(random); randomErr != nil {
		return errors.Join(err, randomErr)
	}
	aside := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"."+hex.EncodeToString(random)+retiredSuffix)
	if renameErr := os.Rename(path, aside); renameErr != nil {
		return errors.Join(err, fmt.Errorf("move %s aside: %w", filepath.Base(path), renameErr))
	}
	return winfs.DeleteOnReboot(aside)
}

func RemoveRetiredFiles(programFiles string) {
	directory := TrayDirectory(programFiles)
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type().IsRegular() && strings.HasPrefix(name, "."+TrayExecutableName+".") && strings.HasSuffix(name, retiredSuffix) {
			_ = os.Remove(filepath.Join(directory, name))
		}
	}
}

// ADR-0128
func RemoveTray(programFiles string) error {
	errs := []error{deleteTrayRunValue(), RetireFile(TrayPath(programFiles))}
	RemoveRetiredFiles(programFiles)
	directory := TrayDirectory(programFiles)
	if err := os.Remove(directory); err != nil && !os.IsNotExist(err) {
		errs = append(errs, winfs.DeleteOnReboot(directory))
	}
	return errors.Join(errs...)
}

func RemoveStatusDirectory(programData string) error {
	directory := StatusDirectory(programData)
	entries, err := os.ReadDir(directory)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || name != "status.json" && !strings.HasPrefix(name, ".status.json.tmp-") {
			continue
		}
		if err := os.Remove(filepath.Join(directory, name)); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	if err := os.Remove(directory); err != nil && !os.IsNotExist(err) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
