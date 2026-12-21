//go:build windows

// ADR-0103
package selfremove

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/PrinterMS/printerms-agent/internal/installtoken"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
	"github.com/PrinterMS/printerms-agent/internal/windowsmaintenance"
	"github.com/PrinterMS/printerms-agent/internal/winfs"
)

const (
	cleanupCommitTimeout = 20 * time.Second
	parentExitTimeout    = 45 * time.Second
	serviceStopTimeout   = 30 * time.Second
	fileRemovalTimeout   = 60 * time.Second
	cleanupPollInterval  = 250 * time.Millisecond
	forcedExitCode       = 0xDCA
)

type cleanupLog struct {
	file   *os.File
	logger *log.Logger
}

type windowsServiceGuard struct {
	manager         *mgr.Mgr
	service         *mgr.Service
	originalStart   uint32
	originalActions []mgr.RecoveryAction
	originalReset   uint32
	originalFlag    bool
	hasService      bool
	closed          bool
}

func RunCleanup(encodedRequest string) error {
	request, err := decodeCleanupRequest(encodedRequest)
	if err != nil {
		return err
	}
	if err := validateWindowsRemovalPlan(request.Plan); err != nil {
		return err
	}
	if err := validateRunningHelper(request.Workspace); err != nil {
		return err
	}
	releaseLock, err := windowsmaintenance.AcquireMachineLock()
	if err != nil {
		return err
	}
	defer releaseLock()
	cleanupLogger, err := openCleanupLog(request.LogPath)
	if err != nil {
		return err
	}
	defer func() { _ = cleanupLogger.Close() }()
	committed := false
	serviceGuard, parentHandle, err := prepareWindowsCleanup(request, cleanupLogger.logger)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(parentHandle) }()
	defer func() {
		if !committed {
			serviceGuard.Restore(cleanupLogger.logger)
		}
		serviceGuard.Close()
	}()

	if err := writeMarker(request.ReadyPath, request.Nonce); err != nil {
		cleanupLogger.logger.Printf("ready marker failed: %v", err)
		return err
	}
	if err := waitForMarker(request.CommitPath, request.Nonce, cleanupCommitTimeout); err != nil {
		cleanupLogger.logger.Printf("commit marker failed: %v", err)
		return err
	}
	committed = true
	cleanupLogger.logger.Printf("cleanup committed for parent PID %d", request.ParentPID)

	cleanupErr := executeCommittedCleanup(request, serviceGuard, parentHandle, cleanupLogger.logger)
	if cleanupErr != nil {
		cleanupLogger.logger.Printf("cleanup failed; service remains disabled and diagnostics are retained: %v", cleanupErr)
		return cleanupErr
	}
	cleanupLogger.logger.Print("agent service, executable, configuration, and state removed successfully")
	serviceGuard.Close()
	if err := cleanupLogger.Close(); err != nil {
		return fmt.Errorf("close cleanup log: %w", err)
	}
	if err := scheduleWorkspaceDeletionOnReboot(request); err != nil {
		return fmt.Errorf("schedule native cleanup-helper deletion on reboot: %w", err)
	}
	return nil
}

func prepareWindowsCleanup(request cleanupRequest, logger *log.Logger) (*windowsServiceGuard, windows.Handle, error) {
	parentHandle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(request.ParentPID))
	if err != nil {
		return nil, 0, fmt.Errorf("open original agent process: %w", err)
	}
	serviceGuard, err := lockDownService(windowsCollectorService)
	if err != nil {
		_ = windows.CloseHandle(parentHandle)
		return nil, 0, err
	}
	if serviceGuard.hasService {
		logger.Print("SCM restart actions cleared and service startup disabled")
	} else {
		logger.Print("agent service is not registered; continuing with foreground cleanup")
	}
	return serviceGuard, parentHandle, nil
}

func executeCommittedCleanup(
	request cleanupRequest,
	serviceGuard *windowsServiceGuard,
	parentHandle windows.Handle,
	logger *log.Logger,
) error {
	if err := waitForParentExit(parentHandle, logger); err != nil {
		return err
	}
	if err := serviceGuard.StopAndDelete(); err != nil {
		return err
	}
	var cleanupErrors []error
	if err := deleteWindowsServices(windowsHelperService, windowsUpdateService); err != nil {
		cleanupErrors = append(cleanupErrors, err)
	}
	for _, target := range cleanupTargets(request) {
		if err := removeTargetWithRetry(target); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	if err := removeEmptyInstallDirectory(request.InstallDir); err != nil {
		logger.Printf("install directory retained because it contains non-agent files: %v", err)
	}
	cleanupErrors = append(cleanupErrors, removeDesktopIntegration(logger)...)
	if len(cleanupErrors) == 0 {
		if err := removeNativeUninstallRegistration(); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	return errors.Join(cleanupErrors...)
}

func removeDesktopIntegration(logger *log.Logger) []error {
	var failures []error
	if programs, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, windows.KF_FLAG_DEFAULT); err != nil {
		failures = append(failures, fmt.Errorf("resolve the Start menu folder for the status shortcut: %w", err))
	} else if err := os.Remove(filepath.Join(programs, installtoken.StatusShortcutFileName)); err != nil && !os.IsNotExist(err) {
		failures = append(failures, fmt.Errorf("remove the status shortcut: %w", err))
	}
	if programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT); err == nil && safeWindowsKnownRoot(filepath.Clean(programFiles)) {
		if err := windowslayout.RemoveTray(filepath.Clean(programFiles)); err != nil {
			failures = append(failures, fmt.Errorf("remove the tray icon and its sign-in Run value: %w", err))
		}
	}
	if programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT); err == nil && safeWindowsKnownRoot(filepath.Clean(programData)) {
		if err := windowslayout.RemoveStatusDirectory(filepath.Clean(programData)); err != nil {
			failures = append(failures, fmt.Errorf("remove the public status folder: %w", err))
		}
	}
	for _, failure := range failures {
		logger.Printf("desktop integration retained: %v", failure)
	}
	return failures
}

func deleteWindowsServices(serviceNames ...string) error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows service manager for auxiliary cleanup: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()

	var deleteErrors []error
	for _, serviceName := range serviceNames {
		service, openErr := manager.OpenService(serviceName)
		if errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			continue
		}
		if openErr != nil {
			deleteErrors = append(deleteErrors, fmt.Errorf("open Windows service %q: %w", serviceName, openErr))
			continue
		}
		deleteErr := service.Delete()
		_ = service.Close()
		if deleteErr != nil && !errors.Is(deleteErr, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			deleteErrors = append(deleteErrors, fmt.Errorf("delete Windows service %q: %w", serviceName, deleteErr))
		}
	}
	return errors.Join(deleteErrors...)
}

func validateRunningHelper(workspace string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve cleanup executable: %w", err)
	}
	if resolved, resolveErr := filepath.EvalSymlinks(executable); resolveErr == nil {
		executable = resolved
	}
	if !pathContains(workspace, executable) || samePath(workspace, executable) {
		return fmt.Errorf("cleanup executable is outside the protected workspace")
	}
	return nil
}

func openCleanupLog(path string) (*cleanupLog, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create cleanup log: %w", err)
	}
	return &cleanupLog{
		file:   file,
		logger: log.New(file, "printerms-cleanup ", log.Ldate|log.Ltime|log.LUTC|log.Lmsgprefix),
	}, nil
}

func (cleanupLogger *cleanupLog) Close() error {
	if cleanupLogger == nil || cleanupLogger.file == nil {
		return nil
	}
	if err := cleanupLogger.file.Sync(); err != nil {
		_ = cleanupLogger.file.Close()
		return err
	}
	err := cleanupLogger.file.Close()
	cleanupLogger.file = nil
	return err
}

func lockDownService(serviceName string) (*windowsServiceGuard, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("connect to Windows service manager: %w", err)
	}
	service, err := manager.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		_ = manager.Disconnect()
		return &windowsServiceGuard{}, nil
	}
	if err != nil {
		_ = manager.Disconnect()
		return nil, fmt.Errorf("open PrinterMS service: %w", err)
	}
	guard := &windowsServiceGuard{manager: manager, service: service, hasService: true}
	if err := guard.captureConfiguration(); err != nil {
		guard.Close()
		return nil, err
	}
	if err := guard.disableRestart(); err != nil {
		guard.Restore(nil)
		guard.Close()
		return nil, err
	}
	return guard, nil
}

func (guard *windowsServiceGuard) captureConfiguration() error {
	configuration, err := guard.service.Config()
	if err != nil {
		return fmt.Errorf("read service configuration: %w", err)
	}
	guard.originalStart = configuration.StartType
	guard.originalActions, err = guard.service.RecoveryActions()
	if err != nil {
		return fmt.Errorf("read service recovery actions: %w", err)
	}
	guard.originalReset, err = guard.service.ResetPeriod()
	if err != nil {
		return fmt.Errorf("read service recovery reset period: %w", err)
	}
	guard.originalFlag, err = guard.service.RecoveryActionsOnNonCrashFailures()
	if err != nil {
		return fmt.Errorf("read service recovery flag: %w", err)
	}
	return nil
}

func (guard *windowsServiceGuard) disableRestart() error {
	if err := changeServiceStartType(guard.service, mgr.StartDisabled); err != nil {
		return fmt.Errorf("disable service startup: %w", err)
	}
	if err := guard.service.ResetRecoveryActions(); err != nil {
		_ = changeServiceStartType(guard.service, guard.originalStart)
		return fmt.Errorf("clear service recovery actions: %w", err)
	}
	if err := guard.service.SetRecoveryActionsOnNonCrashFailures(false); err != nil {
		return fmt.Errorf("clear service recovery flag: %w", err)
	}
	return nil
}

func changeServiceStartType(service *mgr.Service, startType uint32) error {
	return windows.ChangeServiceConfig(
		service.Handle,
		windows.SERVICE_NO_CHANGE,
		startType,
		windows.SERVICE_NO_CHANGE,
		nil, nil, nil, nil, nil, nil, nil,
	)
}

func (guard *windowsServiceGuard) Restore(logger *log.Logger) {
	if guard == nil || !guard.hasService || guard.closed {
		return
	}
	var restoreErrors []error
	if err := changeServiceStartType(guard.service, guard.originalStart); err != nil {
		restoreErrors = append(restoreErrors, fmt.Errorf("restore service start type: %w", err))
	}
	if len(guard.originalActions) == 0 {
		if err := guard.service.ResetRecoveryActions(); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("restore empty recovery actions: %w", err))
		}
	} else if err := guard.service.SetRecoveryActions(guard.originalActions, guard.originalReset); err != nil {
		restoreErrors = append(restoreErrors, fmt.Errorf("restore recovery actions: %w", err))
	}
	if err := guard.service.SetRecoveryActionsOnNonCrashFailures(guard.originalFlag); err != nil {
		restoreErrors = append(restoreErrors, fmt.Errorf("restore recovery flag: %w", err))
	}
	if logger != nil && len(restoreErrors) > 0 {
		logger.Printf("service rollback failed: %v", errors.Join(restoreErrors...))
	}
}

func (guard *windowsServiceGuard) StopAndDelete() error {
	if guard == nil || !guard.hasService || guard.closed {
		return nil
	}
	if err := winfs.StopService(guard.service, serviceStopTimeout, cleanupPollInterval); err != nil {
		return err
	}
	if err := guard.service.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return fmt.Errorf("delete Windows service: %w", err)
	}
	guard.Close()
	return nil
}

func (guard *windowsServiceGuard) Close() {
	if guard == nil || guard.closed {
		return
	}
	if guard.service != nil {
		_ = guard.service.Close()
	}
	if guard.manager != nil {
		_ = guard.manager.Disconnect()
	}
	guard.closed = true
}

func waitForParentExit(parentHandle windows.Handle, logger *log.Logger) error {
	event, err := windows.WaitForSingleObject(parentHandle, uint32(parentExitTimeout.Milliseconds()))
	if err != nil {
		return fmt.Errorf("wait for original agent process: %w", err)
	}
	if event == windows.WAIT_OBJECT_0 {
		return nil
	}
	if event != uint32(windows.WAIT_TIMEOUT) {
		return fmt.Errorf("unexpected parent wait result: %d", event)
	}
	logger.Printf("parent did not exit within %s; terminating committed agent process", parentExitTimeout)
	if err := windows.TerminateProcess(parentHandle, forcedExitCode); err != nil {
		return fmt.Errorf("terminate original agent process: %w", err)
	}
	event, err = windows.WaitForSingleObject(parentHandle, uint32((5 * time.Second).Milliseconds()))
	if err != nil || event != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("original agent process did not terminate after forced exit")
	}
	return nil
}

type cleanupTarget struct {
	label     string
	path      string
	recursive bool
}

func cleanupTargets(request cleanupRequest) []cleanupTarget {
	targets := []cleanupTarget{
		{label: "configuration", path: request.Plan.ConfigPath},
		{label: "data directory", path: request.Plan.DataDir, recursive: true},
		{label: "update directory", path: windowsUpdateDataDir(), recursive: true},
		{label: "agent executable", path: request.Plan.BinaryPath},
		{label: "installed native setup", path: filepath.Join(request.InstallDir, "PrinterMS-Agent-Setup.exe")},
	}
	seen := make(map[string]struct{}, len(targets))
	result := make([]cleanupTarget, 0, len(targets))
	for _, target := range targets {
		if target.path == "" {
			continue
		}
		key := strings.ToLower(filepath.Clean(target.path))
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, target)
	}
	return result
}

func windowsUpdateDataDir() string {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil || !safeWindowsKnownRoot(filepath.Clean(programData)) {
		return ""
	}
	return filepath.Join(filepath.Clean(programData), "PrinterMS", "AgentUpdate")
}

func removeNativeUninstallRegistration() error {
	const keyPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PrinterMS Agent`
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, keyPath); err != nil && !errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("remove PrinterMS Apps & Features registration: %w", err)
	}
	return nil
}

func removeTargetWithRetry(target cleanupTarget) error {
	deadline := time.Now().Add(fileRemovalTimeout)
	var lastErr error
	for {
		if target.recursive {
			lastErr = os.RemoveAll(target.path)
		} else {
			lastErr = os.Remove(target.path)
		}
		if os.IsNotExist(lastErr) {
			return nil
		}
		if lastErr == nil {
			_, statErr := os.Lstat(target.path)
			if os.IsNotExist(statErr) {
				return nil
			}
			if statErr != nil {
				lastErr = fmt.Errorf("verify removal: %w", statErr)
			} else {
				lastErr = fmt.Errorf("path still exists after removal")
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("remove %s %q after retries: %w", target.label, target.path, lastErr)
		}
		time.Sleep(cleanupPollInterval)
	}
}

func removeEmptyInstallDirectory(path string) error {
	err := os.Remove(path)
	if err == nil || os.IsNotExist(err) {
		return nil
	}
	return err
}

func scheduleWorkspaceDeletionOnReboot(request cleanupRequest) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	paths := []string{request.ReadyPath, request.CommitPath, request.LogPath, executable, request.Workspace, request.InstallDir}
	var schedulingErrors []error
	for _, path := range paths {
		if _, statErr := os.Lstat(path); os.IsNotExist(statErr) {
			continue
		} else if statErr != nil {
			schedulingErrors = append(schedulingErrors, fmt.Errorf("inspect %q before reboot cleanup: %w", path, statErr))
			continue
		}
		if moveErr := winfs.DeleteOnReboot(path); moveErr != nil {
			schedulingErrors = append(schedulingErrors, fmt.Errorf("schedule %q: %w", path, moveErr))
		}
	}
	return errors.Join(schedulingErrors...)
}
