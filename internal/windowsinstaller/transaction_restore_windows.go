//go:build windows

package windowsinstaller

import (
	"errors"
	"fmt"
	"log/slog"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func (tx *transaction) prepareRegistryMutation() error {
	tx.registryMayBeChanged = true
	return tx.persistJournal(transactionPhaseRegistryIntent)
}

func (tx *transaction) markCommitted() error {
	tx.committed = true
	if err := tx.persistJournal(transactionPhaseCommitted); err != nil {
		tx.committed = false
		return err
	}
	return nil
}

func captureUninstallRegistry() (uninstallRegistrySnapshot, error) {
	snapshot := uninstallRegistrySnapshot{Strings: map[string]string{}, DWORDs: map[string]uint32{}}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallRegistryKeyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	defer func() { _ = key.Close() }()
	snapshot.Exists = true
	for _, name := range uninstallStringValueNames {
		value, _, valueErr := key.GetStringValue(name)
		if errors.Is(valueErr, syscall.ERROR_FILE_NOT_FOUND) {
			continue
		}
		if valueErr != nil {
			return uninstallRegistrySnapshot{}, valueErr
		}
		snapshot.Strings[name] = value
	}
	for _, name := range uninstallDWORDValueNames {
		value, valueType, valueErr := key.GetIntegerValue(name)
		if errors.Is(valueErr, syscall.ERROR_FILE_NOT_FOUND) {
			continue
		}
		if valueErr != nil || valueType != registry.DWORD || value > uint64(^uint32(0)) {
			return uninstallRegistrySnapshot{}, fmt.Errorf("invalid DWORD registry value %s", name)
		}
		snapshot.DWORDs[name] = uint32(value)
	}
	return snapshot, nil
}

func restoreUninstallRegistry(snapshot uninstallRegistrySnapshot) error {
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, uninstallRegistryKeyPath); err != nil && !errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return err
	}
	if !snapshot.Exists {
		return nil
	}
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallRegistryKeyPath, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer func() { _ = key.Close() }()
	for name, value := range snapshot.Strings {
		if err := key.SetStringValue(name, value); err != nil {
			return err
		}
	}
	for name, value := range snapshot.DWORDs {
		if err := key.SetDWordValue(name, value); err != nil {
			return err
		}
	}
	return nil
}

func (tx *transaction) restoreServices(logger *slog.Logger) error {
	return tx.restoreServicesWithRestart(logger, true)
}

type previousServiceRestoration struct {
	name                string
	wasRunning          bool
	updateConfiguration func() error
	restoreRecovery     func() error
	restoreRecoveryFlag func() error
	restoreSecurity     func() error
	start               func() error
	close               func() error
}

func executePreviousServiceRestorations(restorations []previousServiceRestoration, canRestart bool, existingErrors []error) []error {
	restoreErrors := restorePreviousServiceSettings(restorations, existingErrors)
	if canRestart && len(restoreErrors) == 0 {
		restoreErrors = restartPreviousServices(restorations)
	}
	closeRestoredServiceHandles(restorations)
	return restoreErrors
}

func restorePreviousServiceSettings(restorations []previousServiceRestoration, existingErrors []error) []error {
	restoreErrors := append([]error(nil), existingErrors...)
	for _, restoration := range restorations {
		if err := restoration.updateConfiguration(); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("restore service config %s: %w", restoration.name, err))
		}
		if err := restoration.restoreRecovery(); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("restore service recovery %s: %w", restoration.name, err))
		}
		if err := restoration.restoreRecoveryFlag(); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("restore service recovery flag %s: %w", restoration.name, err))
		}
		if err := restoration.restoreSecurity(); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("restore service security %s: %w", restoration.name, err))
		}
	}
	return restoreErrors
}

// ADR-0124
func restartPreviousServices(restorations []previousServiceRestoration) []error {
	var restartErrors []error
	for _, restoration := range restorations {
		if !restoration.wasRunning {
			continue
		}
		if err := restoration.start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			restartErrors = append(restartErrors, fmt.Errorf("restart previous service %s: %w", restoration.name, err))
		}
	}
	return restartErrors
}

func closeRestoredServiceHandles(restorations []previousServiceRestoration) {
	for _, restoration := range restorations {
		_ = restoration.close()
	}
}

func (tx *transaction) restoreServicesWithRestart(logger *slog.Logger, restartPrevious bool) error {
	if tx.manager == nil {
		return errors.New("Windows service manager is unavailable for restore")
	}
	if len(tx.serviceSnapshots) != len(agentServiceNames) {
		return errors.New("refuse service restore without a complete service inventory")
	}
	for _, name := range agentServiceNames {
		if _, present := tx.serviceSnapshots[name]; !present {
			return fmt.Errorf("refuse service restore without snapshot for %s", name)
		}
	}
	var restoreErrors []error
	var previousServices []previousServiceRestoration
	for _, name := range agentServiceNames {
		snapshot := tx.serviceSnapshots[name]
		service, err := tx.manager.OpenService(name)
		if snapshot == nil {
			if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
				continue
			}
			if err != nil {
				restoreErrors = append(restoreErrors, fmt.Errorf("open new service %s: %w", name, err))
				continue
			}
			if stopErr := stopService(service, serviceStopTimeout); stopErr != nil {
				restoreErrors = append(restoreErrors, fmt.Errorf("stop new service %s before deletion: %w", name, stopErr))
				_ = service.Close()
				continue
			}
			deleteErr := service.Delete()
			_ = service.Close()
			if deleteErr != nil && !errors.Is(deleteErr, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
				restoreErrors = append(restoreErrors, fmt.Errorf("delete new service %s: %w", name, deleteErr))
			}
			continue
		}
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			arguments, splitErr := windows.DecomposeCommandLine(snapshot.Configuration.BinaryPathName)
			if splitErr != nil || len(arguments) == 0 {
				restoreErrors = append(restoreErrors, fmt.Errorf("recreate service %s: invalid previous command line", name))
				continue
			}
			service, err = tx.manager.CreateService(name, arguments[0], snapshot.Configuration, arguments[1:]...)
		}
		if err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("open previous service %s: %w", name, err))
			continue
		}
		if stopErr := stopService(service, serviceStopTimeout); stopErr != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("stop service %s before restoring configuration: %w", name, stopErr))
			_ = service.Close()
			continue
		}
		previousServices = append(previousServices, previousServiceRestoration{
			name:       name,
			wasRunning: snapshot.WasRunning,
			updateConfiguration: func() error {
				return service.UpdateConfig(snapshot.Configuration)
			},
			restoreRecovery: func() error {
				return setServiceRecoveryActions(service, snapshot.Recovery, snapshot.RecoveryReset)
			},
			restoreRecoveryFlag: func() error {
				return service.SetRecoveryActionsOnNonCrashFailures(snapshot.RecoveryOnFail)
			},
			restoreSecurity: func() error {
				return applyNamedSecurity(name, windows.SE_SERVICE, snapshot.Security)
			},
			start: func() error {
				return service.Start()
			},
			close: service.Close,
		})
	}
	restoreErrors = executePreviousServiceRestorations(previousServices, restartPrevious, restoreErrors)
	logger.Warn("restored previous Windows service configuration",
		slog.Bool("service_restart_permitted", restartPrevious && len(restoreErrors) == 0),
		slog.Int("errors", len(restoreErrors)),
	)
	return errors.Join(restoreErrors...)
}

func serviceIsStopped(service *mgr.Service) (bool, error) {
	status, err := service.Query()
	if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return true, nil
	}
	return err == nil && status.State == svc.Stopped, err
}
