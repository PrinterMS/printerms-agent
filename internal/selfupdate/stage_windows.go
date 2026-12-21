//go:build windows

package selfupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
	"golang.org/x/sys/windows"
)

const (
	windowsCollectorService = "printerms-agent"
	windowsUpdateService    = "printerms-agent-update-helper"
	// ADR-0109
	windowsStageWait = 90 * time.Second
)

type windowsUpdateMarkers struct {
	request  string
	pending  string
	commit   string
	accepted string
	armed    string
}

func windowsUpdateProtocolPaths(dataDir string) windowsUpdateMarkers {
	return windowsUpdateMarkers{
		request:  filepath.Join(dataDir, "update.request"),
		pending:  filepath.Join(dataDir, "update.commit.pending"),
		commit:   filepath.Join(dataDir, "update.commit"),
		accepted: filepath.Join(dataDir, "update.accepted"),
		armed:    filepath.Join(dataDir, "update.armed"),
	}
}

func Supported() bool { return true }

// ADR-0109
func stagePlatform(plan Plan) (func() error, error) {
	if err := validateWindowsUpdateDirectory(plan.DataDir); err != nil {
		return nil, err
	}
	paths := windowsUpdateProtocolPaths(plan.DataDir)
	_ = os.Remove(filepath.Join(plan.DataDir, windowsHelperErrorName))
	_ = os.Remove(filepath.Join(plan.DataDir, windowsTransactionErrorName))
	for _, path := range []string{paths.request, paths.pending, paths.commit, paths.accepted, paths.armed} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("clear stale Windows update marker: %w", err)
		}
	}
	if err := writeExclusiveMarker(paths.pending, 0o600); err != nil {
		return nil, fmt.Errorf("prepare Windows update commit: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(paths.pending)
			_ = os.Remove(paths.request)
		}
	}()
	if err := writeExclusiveMarker(paths.request, 0o600); err != nil {
		return nil, fmt.Errorf("request Windows update helper: %w", err)
	}
	if err := startWindowsUpdateHelper(); err != nil {
		return nil, agentupdate.WithDetail(agentupdate.DetailHelperMissing, fmt.Errorf("start Windows update helper: %w", err))
	}
	if err := waitForWindowsUpdateMarker(paths.accepted, windowsStageWait, systemOwnsWindowsUpdateMarker); err != nil {
		return nil, agentupdate.WithDetail(windowsHelperFailureDetail(plan.DataDir), fmt.Errorf("wait for trusted Windows update acceptance: %w", err))
	}
	cleanup = false
	return func() error {
		if err := os.Rename(paths.pending, paths.commit); err != nil {
			return fmt.Errorf("commit Windows update: %w", err)
		}
		if err := waitForWindowsUpdateMarker(paths.armed, windowsStageWait, systemOwnsWindowsUpdateMarker); err != nil {
			return agentupdate.WithDetail(windowsHelperFailureDetail(plan.DataDir), fmt.Errorf("wait for armed Windows update transaction: %w", err))
		}
		return nil
	}, nil
}

func validateWindowsUpdateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect Windows state directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("Windows state path is not a real directory")
	}
	attributes, err := windowsUpdateFileAttributes(path)
	if err != nil || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("Windows state directory is a reparse point or cannot be verified")
	}
	return nil
}

func waitForWindowsUpdateMarker(path string, timeout time.Duration, trusted func(string) bool) error {
	deadline := time.Now().Add(timeout)
	for {
		if trusted(path) {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("trusted marker did not appear within %s", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func windowsUpdateFileAttributes(path string) (uint32, error) {
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.GetFileAttributes(pointer)
}

func regularWindowsUpdateFileOwnedBy(path string, expected *windows.SID) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	attributes, err := windowsUpdateFileAttributes(path)
	if err != nil || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || descriptor == nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	return err == nil && owner != nil && owner.Equals(expected)
}

func systemOwnsWindowsUpdateMarker(path string) bool {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	return err == nil && regularWindowsUpdateFileOwnedBy(path, system)
}

func collectorOwnsWindowsUpdateFile(path string) bool {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\`+windowsCollectorService)
	return err == nil && regularWindowsUpdateFileOwnedBy(path, sid)
}

func windowsHelperFailureDetail(dataDir string) string {
	path := filepath.Join(dataDir, windowsHelperErrorName)
	if !systemOwnsWindowsUpdateMarker(path) {
		return agentupdate.DetailHelperTimeout
	}
	raw, err := readWindowsUpdateFile(path, protocolMaxBytes)
	if err != nil {
		return agentupdate.DetailHelperTimeout
	}
	var record windowsHelperErrorRecord
	if err := strictjson.Decode(raw, &record, protocolMaxBytes, 4); err != nil || !agentupdate.ValidFailureDetail(record.Code) {
		return agentupdate.DetailHelperRejected
	}
	return record.Code
}

func startWindowsUpdateHelper() error {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(manager) }()
	name, err := windows.UTF16PtrFromString(windowsUpdateService)
	if err != nil {
		return err
	}
	service, err := windows.OpenService(manager, name, windows.SERVICE_START)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(service) }()
	if err := windows.StartService(service, 0, nil); err != nil && err != windows.ERROR_SERVICE_ALREADY_RUNNING {
		return err
	}
	return nil
}
