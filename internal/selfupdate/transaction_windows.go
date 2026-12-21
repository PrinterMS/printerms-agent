//go:build windows

package selfupdate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
	"github.com/PrinterMS/printerms-agent/internal/winfs"
)

const (
	windowsTransactionFileName = "transaction.json"
	windowsRunnerFileName      = "printerms-agent-update-runner.exe"
	windowsServiceWait         = 30 * time.Second
	windowsServiceRecoverWait  = 2 * time.Minute
	// ADR-0109
	windowsServiceStopWait  = 90 * time.Second
	windowsReplaceRetryWait = 60 * time.Second
)

type windowsTransactionRecord struct {
	SchemaVersion    int    `json:"schema_version"`
	HelperPID        int    `json:"helper_pid"`
	BinaryPath       string `json:"binary_path"`
	ConfigPath       string `json:"config_path"`
	DataDir          string `json:"data_dir"`
	CurrentVersion   string `json:"current_version"`
	TargetVersion    string `json:"target_version"`
	ManifestSequence uint64 `json:"manifest_sequence"`
	CandidateSHA256  string `json:"candidate_sha256"`
	BackupSHA256     string `json:"backup_sha256"`
	Nonce            string `json:"nonce"`
	CollectorSID     string `json:"collector_sid"`
}

func RunPrivilegedTransaction(plan Plan) error {
	if !windowsUpdateProcessIsLocalSystem() {
		return errors.New("privileged Windows update transaction must run as LocalSystem")
	}
	validated, err := validatePlan(plan)
	if err != nil {
		return err
	}
	if validated.ConfigPath == "" {
		return errors.New("privileged Windows update transaction requires a configuration path")
	}
	updateRoot, err := secureWindowsUpdateRoot()
	if err != nil {
		return err
	}
	record, err := readWindowsTransaction(updateRoot, validated)
	if err != nil {
		return err
	}
	defer func() { _ = winfs.DeleteOnReboot(filepath.Join(updateRoot, windowsRunnerFileName)) }()
	if err := waitForWindowsProcessExit("Windows update helper", record.HelperPID, windowsHelperCommitWait); err != nil {
		return err
	}
	paths := windowsUpdateProtocolPaths(record.DataDir)
	if !systemOwnsWindowsUpdateMarker(paths.armed) || !collectorOwnsWindowsUpdateFile(paths.commit) {
		return errors.New("native Windows update transaction was not fully committed")
	}
	errorPath := filepath.Join(record.DataDir, windowsTransactionErrorName)
	_ = os.Remove(errorPath)
	applyErr := applyWindowsTransaction(updateRoot, record)
	if applyErr != nil {
		_ = writeWindowsSystemJSON(errorPath, windowsHelperErrorRecord{SchemaVersion: 1, Error: applyErr.Error(), Code: helperFailureCode(applyErr)})
	}
	return applyErr
}

// ADR-0088
func platformTransactionPending(dataDir string) bool {
	paths := windowsUpdateProtocolPaths(dataDir)
	for _, path := range []string{paths.request, paths.pending, paths.commit, paths.accepted, paths.armed} {
		if stateFileMayExist(path) {
			return true
		}
	}
	return false
}

func readWindowsTransaction(updateRoot string, plan Plan) (windowsTransactionRecord, error) {
	path := filepath.Join(updateRoot, windowsTransactionFileName)
	if !systemOwnsWindowsUpdateMarker(path) {
		return windowsTransactionRecord{}, errors.New("native Windows update transaction is not LocalSystem-owned")
	}
	raw, err := readWindowsUpdateFile(path, protocolMaxBytes)
	if err != nil {
		return windowsTransactionRecord{}, err
	}
	var record windowsTransactionRecord
	if err := strictjson.Decode(raw, &record, protocolMaxBytes, 16); err != nil {
		return windowsTransactionRecord{}, fmt.Errorf("decode native Windows update transaction: %w", err)
	}
	record.BinaryPath, err = validatePath("installed binary", record.BinaryPath)
	if err != nil {
		return windowsTransactionRecord{}, err
	}
	record.ConfigPath, err = validatePath("configuration", record.ConfigPath)
	if err != nil {
		return windowsTransactionRecord{}, err
	}
	record.DataDir, err = validatePath("data directory", record.DataDir)
	if err != nil {
		return windowsTransactionRecord{}, err
	}
	newer, versionErr := agentupdate.IsNewerVersion(record.CurrentVersion, record.TargetVersion)
	if record.SchemaVersion != 1 || record.HelperPID <= 0 || record.ManifestSequence == 0 ||
		!validNonce(record.Nonce) || versionErr != nil || !newer ||
		!isLowerHex(record.CandidateSHA256, 64) || !isLowerHex(record.BackupSHA256, 64) {
		return windowsTransactionRecord{}, errors.New("native Windows update transaction is invalid")
	}
	if !strings.EqualFold(record.ConfigPath, plan.ConfigPath) ||
		!strings.EqualFold(record.DataDir, plan.DataDir) || record.CurrentVersion != plan.CurrentVersion {
		return windowsTransactionRecord{}, errors.New("native Windows update transaction does not match the signed runner configuration")
	}
	collectorSID, _, _, err := windows.LookupSID("", `NT SERVICE\`+windowsCollectorService)
	if err != nil || record.CollectorSID != collectorSID.String() {
		return windowsTransactionRecord{}, errors.New("native Windows update transaction has an invalid collector identity")
	}
	return record, nil
}

func applyWindowsTransaction(updateRoot string, record windowsTransactionRecord) error {
	candidate := filepath.Join(updateRoot, windowsCandidateFileName)
	backup := filepath.Join(updateRoot, windowsBackupFileName)
	paths := windowsUpdateProtocolPaths(record.DataDir)
	health := filepath.Join(record.DataDir, healthyFileName)
	probation := filepath.Join(record.DataDir, probationFileName)
	rollback := filepath.Join(record.DataDir, rollbackFileName)
	transaction := filepath.Join(updateRoot, windowsTransactionFileName)
	defer func() {
		for _, path := range []string{candidate, backup, health, probation, transaction} {
			_ = os.Remove(path)
		}
		cleanupWindowsUpdateMarkers(paths)
	}()
	if !systemOwnsWindowsUpdateMarker(candidate) || !systemOwnsWindowsUpdateMarker(backup) {
		return errors.New("protected Windows update payload is not LocalSystem-owned")
	}
	if digest, err := sha256File(candidate); err != nil || digest != record.CandidateSHA256 {
		return errors.New("protected Windows candidate digest mismatch")
	}
	if digest, err := sha256File(backup); err != nil || digest != record.BackupSHA256 {
		return errors.New("protected Windows rollback digest mismatch")
	}
	if err := stopWindowsCollector(); err != nil {
		if startErr := ensureWindowsCollectorRunning(); startErr != nil {
			return fmt.Errorf("%w; restarting the unchanged agent also failed: %v", err, startErr)
		}
		return err
	}
	applyErr := replaceWindowsInstalledBinary(candidate, record.BinaryPath, record.CandidateSHA256, record.CollectorSID)
	if applyErr == nil {
		applyErr = verifyWindowsCandidateVersion(record.BinaryPath, record.TargetVersion)
	}
	if applyErr == nil {
		applyErr = startWindowsCollector()
	}
	if applyErr == nil {
		applyErr = waitForWindowsUpdateHealth(health, record)
	}
	if applyErr == nil {
		_ = os.Remove(rollback)
		return nil
	}
	_ = stopWindowsCollector()
	if err := replaceWindowsInstalledBinary(backup, record.BinaryPath, record.BackupSHA256, record.CollectorSID); err != nil {
		_ = ensureWindowsCollectorRunning()
		return fmt.Errorf("Windows update failed (%v) and rollback replacement failed: %w", applyErr, err)
	}
	if err := verifyWindowsCandidateVersion(record.BinaryPath, record.CurrentVersion); err != nil {
		_ = ensureWindowsCollectorRunning()
		return fmt.Errorf("Windows update failed (%v) and restored version proof failed: %w", applyErr, err)
	}
	_ = os.Remove(rollback)
	rollbackState := rollbackRecord{SchemaVersion: 1, TargetVersion: record.TargetVersion, ManifestSequence: record.ManifestSequence}
	if err := writeWindowsSystemJSON(rollback, rollbackState); err != nil {
		_ = ensureWindowsCollectorRunning()
		return fmt.Errorf("Windows update failed (%v) and rollback state could not be recorded: %w", applyErr, err)
	}
	if err := ensureWindowsCollectorRunning(); err != nil {
		return fmt.Errorf("Windows update failed (%v) and restored service could not start: %w", applyErr, err)
	}
	return fmt.Errorf("Windows update rolled back after candidate failure: %w", applyErr)
}

func replaceWindowsInstalledBinary(source, destination, expectedDigest, collectorSID string) error {
	if err := validateWindowsInstalledBinary(destination); err != nil {
		return err
	}
	temporary := destination + ".update-new"
	_ = os.Remove(temporary)
	if err := copyWindowsUpdateFile(source, temporary); err != nil {
		return err
	}
	defer func() { _ = os.Remove(temporary) }()
	if digest, err := sha256File(temporary); err != nil || digest != expectedDigest {
		return errors.New("Windows replacement copy digest mismatch")
	}
	if err := moveWindowsFileReplacing(temporary, destination); err != nil {
		return fmt.Errorf("atomically replace Windows agent: %w", err)
	}
	return secureWindowsAgentFile(destination, collectorSID)
}

func moveWindowsFileReplacing(from, to string) error {
	deadline := time.Now().Add(windowsReplaceRetryWait)
	for {
		err := winfs.Replace(from, to)
		if err == nil {
			return nil
		}
		retryable := errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
		if !retryable || time.Now().After(deadline) {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func secureWindowsAgentFile(path, collectorSID string) error {
	descriptor, err := windows.SecurityDescriptorFromString(
		"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;" + collectorSID + ")",
	)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	group, _, err := descriptor.Group()
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, group, dacl, nil)
}

func waitForWindowsProcessExit(label string, pid int, timeout time.Duration) error {
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open %s process: %w", label, err)
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	result, err := windows.WaitForSingleObject(handle, uint32(timeout/time.Millisecond))
	if err != nil {
		return err
	}
	if result != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("%s did not exit before the native transaction deadline", label)
	}
	return nil
}

func stopWindowsCollector() error {
	manager, service, err := openWindowsCollector()
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	defer func() { _ = service.Close() }()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Stopped {
		return nil
	}
	if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("stop Windows agent service: %w", err)
	}
	if err := waitForWindowsServiceState(service, svc.Stopped, windowsServiceStopWait); err != nil {
		return err
	}
	if status.ProcessId == 0 {
		return nil
	}
	if err := waitForWindowsProcessExit("Windows agent service", int(status.ProcessId), windowsServiceStopWait); err != nil {
		return agentupdate.WithDetail(agentupdate.DetailServiceStop, err)
	}
	return nil
}

func startWindowsCollector() error {
	manager, service, err := openWindowsCollector()
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	defer func() { _ = service.Close() }()
	if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start Windows agent service: %w", err)
	}
	return waitForWindowsServiceState(service, svc.Running, windowsServiceWait)
}

func ensureWindowsCollectorRunning() error {
	manager, service, err := openWindowsCollector()
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	defer func() { _ = service.Close() }()
	deadline := time.Now().Add(windowsServiceRecoverWait)
	for {
		status, err := service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				return fmt.Errorf("start Windows agent service: %w", err)
			}
			return waitForWindowsServiceState(service, svc.Running, windowsServiceWait)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the Windows agent service is still in state %d after %s", status.State, windowsServiceRecoverWait)
		}
		time.Sleep(time.Second)
	}
}

func openWindowsCollector() (*mgr.Mgr, *mgr.Service, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	service, err := manager.OpenService(windowsCollectorService)
	if err != nil {
		_ = manager.Disconnect()
		return nil, nil, err
	}
	return manager, service, nil
}

func waitForWindowsServiceState(service *mgr.Service, expected svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == expected {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return agentupdate.WithDetail(agentupdate.DetailServiceStop, fmt.Errorf("Windows agent service did not reach state %d within %s", expected, timeout))
}

func waitForWindowsUpdateHealth(path string, record windowsTransactionRecord) error {
	deadline := time.Now().Add(windowsProbationWait)
	for time.Now().Before(deadline) {
		if collectorOwnsWindowsUpdateFile(path) {
			raw, err := readWindowsUpdateFile(path, protocolMaxBytes)
			if err != nil {
				return err
			}
			var health healthRecord
			if err := strictjson.Decode(raw, &health, protocolMaxBytes, 4); err != nil {
				return err
			}
			if health.SchemaVersion == 1 && health.Nonce == record.Nonce && health.Version == record.TargetVersion {
				return nil
			}
			return errors.New("Windows update health acknowledgement does not match probation")
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("updated Windows agent did not complete an authenticated backend heartbeat during probation")
}
