//go:build windows

package windowsinstaller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSafeRemoveTreeDoesNotFollowChildReparsePoint(t *testing.T) {
	requireElevatedBoundaryTest(t)
	base := t.TempDir()
	printerMSRoot := filepath.Join(base, "PrinterMS")
	target := filepath.Join(printerMSRoot, "LegacyState")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "must-survive.txt")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(target, "junction")); err != nil {
		t.Skipf("Windows test host cannot create a directory symlink: %v", err)
	}
	if err := applySDDL(printerMSRoot, windows.SE_FILE_OBJECT, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}

	if err := safeRemoveTree(target); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("recursive cleanup followed a reparse point: %v", err)
	}
}

func TestSafeRemoveTreeRejectsAncestorReparsePoint(t *testing.T) {
	requireElevatedBoundaryTest(t)
	base := t.TempDir()
	printerMSRoot := filepath.Join(base, "PrinterMS")
	outsideTarget := filepath.Join(base, "outside", "LegacyState")
	if err := os.MkdirAll(outsideTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(outsideTarget, "must-survive.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(printerMSRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "outside"), filepath.Join(printerMSRoot, "redirect")); err != nil {
		t.Skipf("Windows test host cannot create a directory symlink: %v", err)
	}
	if err := applySDDL(printerMSRoot, windows.SE_FILE_OBJECT, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}

	if err := safeRemoveTree(filepath.Join(printerMSRoot, "redirect", "LegacyState")); err == nil {
		t.Fatal("recursive cleanup accepted an ancestor reparse point")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("rejected ancestor path still changed its target: %v", err)
	}
}

func TestProtectedTreeBoundaryRejectsShortPathAlias(t *testing.T) {
	requireElevatedBoundaryTest(t)
	base := t.TempDir()
	printerMSRoot := filepath.Join(base, "PrinterMS")
	target := filepath.Join(printerMSRoot, "Long Legacy State Directory")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := applySDDL(printerMSRoot, windows.SE_FILE_OBJECT, systemAdministratorsDirectorySDDL); err != nil {
		t.Fatal(err)
	}
	shortTarget, err := windowsShortPath(target)
	if err != nil || strings.EqualFold(filepath.Clean(shortTarget), filepath.Clean(target)) {
		t.Skipf("8.3 aliases are unavailable on this Windows volume: %v", err)
	}

	lock, err := lockProtectedTreeForRemoval(shortTarget)
	if lock != nil {
		lock.close()
	}
	if err == nil {
		t.Fatal("managed removal accepted an 8.3 path alias")
	}
}

func requireElevatedBoundaryTest(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("protected deletion boundary requires an elevated Windows test token")
	}
}

func windowsShortPath(path string) (string, error) {
	longPath, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buffer := make([]uint16, maximumWindowsPathCodeUnits)
	length, err := windows.GetShortPathName(longPath, &buffer[0], uint32(len(buffer)))
	if err != nil {
		return "", err
	}
	if length == 0 || length >= uint32(len(buffer)) {
		return "", os.ErrInvalid
	}
	return windows.UTF16ToString(buffer[:length]), nil
}
