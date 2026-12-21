//go:build windows

package windowsinstaller

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

// ADR-0124
func beginTransaction(paths Paths, workspace activationWorkspace, logger *slog.Logger, preserveIdentity bool) (*transaction, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("connect to Windows service manager: %w", err)
	}
	tx := &transaction{
		paths:            paths,
		nonce:            filepath.Base(workspace.Root),
		backupInstallDir: paths.InstallDir + ".printerms-rollback-" + filepath.Base(workspace.Root),
		backupDataDir:    paths.DataDir + ".printerms-rollback-" + filepath.Base(workspace.Root),
		serviceSnapshots: make(map[string]*serviceSnapshot),
		journalPath:      filepath.Join(workspace.Root, commitJournalFile),
		manager:          manager,
		preserveIdentity: preserveIdentity,
	}
	failed := true
	servicesMayBeChanged := false
	defer func() {
		if failed && servicesMayBeChanged {
			_ = tx.restoreServices(logger)
		}
		if failed {
			_ = manager.Disconnect()
		}
	}()
	if err := tx.captureFilesystemAndRegistryState(!preserveIdentity); err != nil {
		return nil, err
	}
	if preserveIdentity {
		currentToken, tokenErr := readFixedDeviceToken(paths.DataDir)
		if tokenErr != nil {
			return nil, fmt.Errorf("capture identity preserved by update: %w", tokenErr)
		}
		tx.preservedIdentityHash = hashInstallerSecret(currentToken)
		preservedTokenSecurity, securityErr := captureNamedSecurity(
			filepath.Join(paths.DataDir, deviceTokenFile),
			windows.SE_FILE_OBJECT,
		)
		if securityErr != nil {
			return nil, fmt.Errorf("capture preserved device token security: %w", securityErr)
		}
		tx.preservedTokenSecurity = preservedTokenSecurity
	} else {
		approvedToken, approved, tokenErr := workspace.loadApprovedToken()
		if tokenErr != nil {
			return nil, fmt.Errorf("capture approved activation identity: %w", tokenErr)
		}
		if !approved {
			return nil, errors.New("fresh installation has no approved activation identity")
		}
		tx.activationTokenHash = hashInstallerSecret(string(approvedToken))
	}
	for _, name := range agentServiceNames {
		service, openErr := manager.OpenService(name)
		if errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			tx.serviceSnapshots[name] = nil
			continue
		}
		if openErr != nil {
			return nil, fmt.Errorf("open service %s: %w", name, openErr)
		}
		snapshot, snapshotErr := captureServiceSnapshot(service, name)
		if snapshotErr != nil {
			_ = service.Close()
			return nil, fmt.Errorf("snapshot service %s: %w", name, snapshotErr)
		}
		tx.serviceSnapshots[name] = snapshot
		if name != CollectorServiceName && snapshot.WasRunning {
			_ = service.Close()
			return nil, fmt.Errorf("privileged helper %s is active", name)
		}
		_ = service.Close()
	}
	if err := tx.persistJournal(transactionPhasePrepared); err != nil {
		return nil, fmt.Errorf("persist transaction snapshot: %w", err)
	}
	if collector := tx.serviceSnapshots[CollectorServiceName]; collector != nil && collector.WasRunning {
		service, openErr := manager.OpenService(CollectorServiceName)
		if openErr != nil {
			return nil, fmt.Errorf("reopen collector service: %w", openErr)
		}
		servicesMayBeChanged = true
		stopErr := stopService(service, serviceStopTimeout)
		_ = service.Close()
		if stopErr != nil {
			return nil, fmt.Errorf("stop service %s: %w", CollectorServiceName, stopErr)
		}
	}
	if err := tx.persistJournal(transactionPhaseServicesStopped); err != nil {
		return nil, fmt.Errorf("persist stopped-service transaction state: %w", err)
	}
	for _, name := range helperServiceNames {
		service, openErr := manager.OpenService(name)
		if errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			continue
		}
		if openErr != nil {
			return nil, fmt.Errorf("recheck helper service %s: %w", name, openErr)
		}
		status, queryErr := service.Query()
		_ = service.Close()
		if queryErr != nil || status.State != svc.Stopped {
			return nil, fmt.Errorf("privileged helper %s started during installation preparation", name)
		}
	}
	if err := tx.validateQuarantineSource(); err != nil {
		return nil, fmt.Errorf("validate orphaned identity before replacement: %w", err)
	}
	logger.Info("Windows services stopped and snapshotted")
	failed = false
	return tx, nil
}

func captureServiceSnapshot(service *mgr.Service, name string) (*serviceSnapshot, error) {
	configuration, err := service.Config()
	if err != nil {
		return nil, err
	}
	status, err := service.Query()
	if err != nil {
		return nil, err
	}
	recovery, err := service.RecoveryActions()
	if err != nil {
		return nil, err
	}
	recoveryReset, err := service.ResetPeriod()
	if err != nil {
		return nil, err
	}
	recoveryOnFail, err := service.RecoveryActionsOnNonCrashFailures()
	if err != nil {
		return nil, err
	}
	security, err := captureNamedSecurity(name, windows.SE_SERVICE)
	if err != nil {
		return nil, err
	}
	return &serviceSnapshot{
		Configuration: configuration, WasRunning: status.State != svc.Stopped,
		Recovery: recovery, RecoveryReset: recoveryReset, RecoveryOnFail: recoveryOnFail,
		Security: security,
	}, nil
}

// ADR-0124
func (tx *transaction) commitFiles(payload, token []byte, configuration config.Config, preserveState bool) error {
	if tx.hadInstallDir {
		if err := prepareDirectoryForAdministrativeRename(tx.paths.InstallDir); err != nil {
			return fmt.Errorf("prepare previous install directory for quarantine: %w", err)
		}
		if err := os.Rename(tx.paths.InstallDir, tx.backupInstallDir); err != nil {
			return fmt.Errorf("quarantine previous install directory: %w", err)
		}
		if err := applySDDL(tx.backupInstallDir, windows.SE_FILE_OBJECT, systemAdministratorsDirectorySDDL); err != nil {
			return fmt.Errorf("protect previous install backup: %w", err)
		}
	} else if _, err := os.Lstat(tx.paths.InstallDir); !os.IsNotExist(err) {
		if err == nil {
			return errors.New("install directory appeared during transaction")
		}
		return err
	}
	if preserveState {
		if !tx.hadDataDir {
			return errors.New("existing state directory disappeared during update preparation")
		}
		if _, err := os.Lstat(tx.paths.DataDir); err != nil {
			return fmt.Errorf("verify preserved state directory: %w", err)
		}
		if err := config.HoldTokenProtection(tx.paths.DataDir); err != nil {
			return fmt.Errorf("hold device token protection during the upgrade: %w", err)
		}
	} else if tx.hadDataDir {
		if err := prepareDirectoryForAdministrativeRename(tx.paths.DataDir); err != nil {
			return fmt.Errorf("prepare previous state directory for quarantine: %w", err)
		}
		if err := os.Rename(tx.paths.DataDir, tx.backupDataDir); err != nil {
			return fmt.Errorf("quarantine previous state directory: %w", err)
		}
		if err := applySDDL(tx.backupDataDir, windows.SE_FILE_OBJECT, systemAdministratorsDirectorySDDL); err != nil {
			return fmt.Errorf("protect previous state backup: %w", err)
		}
	} else if _, err := os.Lstat(tx.paths.DataDir); !os.IsNotExist(err) {
		if err == nil {
			return errors.New("state directory appeared during transaction")
		}
		return err
	}

	tx.createdInstallDir = true
	tx.createdDataDir = !preserveState
	if err := tx.persistJournal(transactionPhaseFilesIntent); err != nil {
		return fmt.Errorf("persist file transaction intent: %w", err)
	}
	if err := createProtectedDirectory(tx.paths.InstallDir, systemAdministratorsDirectorySDDL); err != nil {
		return err
	}
	if !preserveState {
		if err := createProtectedDirectory(tx.paths.DataDir, systemAdministratorsDirectorySDDL); err != nil {
			return err
		}
	}
	if err := createProtectedDirectory(tx.paths.UpdateDir, systemAdministratorsDirectorySDDL); err != nil {
		return err
	}
	if err := atomicfile.WritePrivate(tx.paths.AgentPath, payload); err != nil {
		return fmt.Errorf("write agent executable: %w", err)
	}
	if err := config.MarkSetupReadsProtectedToken(tx.paths.InstallDir); err != nil {
		return fmt.Errorf("mark the installed Setup as reading protected device tokens: %w", err)
	}
	encoded, err := json.MarshalIndent(configuration, "", "  ")
	if err != nil {
		return fmt.Errorf("serialize agent configuration: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := atomicfile.WritePrivate(tx.paths.ConfigPath, encoded); err != nil {
		return fmt.Errorf("write agent configuration: %w", err)
	}
	if !preserveState {
		if err := config.WriteProtectedTokenFile(filepath.Join(tx.paths.DataDir, deviceTokenFile), string(token)); err != nil {
			return fmt.Errorf("commit approved device token: %w", err)
		}
	}
	return nil
}

// ADR-0124
func prepareDirectoryForAdministrativeRename(path string) error {
	return withRestorePrivilege(func() error {
		return applySDDL(path, windows.SE_FILE_OBJECT, systemAdministratorsDirectorySDDL)
	})
}

func (tx *transaction) configureServices() error {
	collectorConfig := mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: `NT SERVICE\` + CollectorServiceName,
		DisplayName:      "PrinterMS Data Collection Agent",
		Description:      "Read-only printer monitoring over outbound HTTPS; no inbound listener.",
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
		DelayedAutoStart: true,
	}
	collector, err := ensureService(tx.manager, CollectorServiceName, tx.paths.AgentPath, collectorConfig, "--config", tx.paths.ConfigPath)
	if err != nil {
		return err
	}
	if err := collector.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 60); err != nil {
		_ = collector.Close()
		return fmt.Errorf("configure collector recovery: %w", err)
	}
	if err := collector.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		_ = collector.Close()
		return fmt.Errorf("configure collector non-crash recovery: %w", err)
	}
	_ = collector.Close()

	helpers := []struct {
		name, displayName, argument string
	}{
		{RemovalServiceName, "PrinterMS privileged decommission helper", "--privileged-decommission-helper"},
		{UpdateServiceName, "PrinterMS privileged signed-update helper", "--privileged-update-helper"},
	}
	for _, helper := range helpers {
		service, helperErr := ensureService(tx.manager, helper.name, tx.paths.AgentPath, mgr.Config{
			ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
			StartType:        mgr.StartManual,
			ErrorControl:     mgr.ErrorNormal,
			ServiceStartName: "LocalSystem",
			DisplayName:      helper.displayName,
			Description:      helper.displayName + "; may only be started by the PrinterMS collector service.",
		}, "--config", tx.paths.ConfigPath, helper.argument)
		if helperErr != nil {
			return helperErr
		}
		_ = service.Close()
	}
	return nil
}

func ensureService(manager *mgr.Mgr, name, executable string, desired mgr.Config, args ...string) (*mgr.Service, error) {
	service, err := manager.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		created, createErr := manager.CreateService(name, executable, desired, args...)
		if createErr != nil {
			return nil, fmt.Errorf("create service %s: %w", name, createErr)
		}
		return created, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open service %s: %w", name, err)
	}
	desired.BinaryPathName = syscall.EscapeArg(executable)
	for _, argument := range args {
		desired.BinaryPathName += " " + syscall.EscapeArg(argument)
	}
	if err := service.UpdateConfig(desired); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("update service %s: %w", name, err)
	}
	return service, nil
}

func (tx *transaction) applyFinalACLs() error {
	serviceSID, _, _, err := windows.LookupSID("", `NT SERVICE\`+CollectorServiceName)
	if err != nil {
		return fmt.Errorf("resolve collector service SID: %w", err)
	}
	sid := serviceSID.String()
	if sid == "" {
		return errors.New("collector service SID is empty")
	}
	if err := applySDDL(tx.paths.DataDir, windows.SE_FILE_OBJECT,
		"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+sid+")"); err != nil {
		return fmt.Errorf("protect state directory: %w", err)
	}
	if err := applySDDL(tx.paths.InstallDir, windows.SE_FILE_OBJECT,
		"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;"+sid+")"); err != nil {
		return fmt.Errorf("protect install directory: %w", err)
	}
	if err := applySDDL(tx.paths.ConfigPath, windows.SE_FILE_OBJECT,
		"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;"+sid+")"); err != nil {
		return fmt.Errorf("protect agent configuration: %w", err)
	}
	if err := applySDDL(tx.paths.AgentPath, windows.SE_FILE_OBJECT,
		"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;"+sid+")"); err != nil {
		return fmt.Errorf("protect agent executable: %w", err)
	}
	if err := applySDDL(config.SetupReadsProtectedTokenPath(tx.paths.InstallDir), windows.SE_FILE_OBJECT,
		"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;"+sid+")"); err != nil {
		return fmt.Errorf("protect the installed Setup token marker: %w", err)
	}
	if err := applySDDL(filepath.Join(tx.paths.DataDir, deviceTokenFile), windows.SE_FILE_OBJECT,
		"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFW;;;"+sid+")"); err != nil {
		return fmt.Errorf("protect device token: %w", err)
	}
	for _, serviceName := range helperServiceNames {
		if err := applySDDL(serviceName, windows.SE_SERVICE,
			"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RP;;;"+sid+")"); err != nil {
			return fmt.Errorf("protect helper service %s: %w", serviceName, err)
		}
	}
	return nil
}
