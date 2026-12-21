//go:build windows

package windowsinstaller

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

// ADR-0124
func (tx *transaction) rollback(logger *slog.Logger) error {
	var rollbackErrors []error
	for _, name := range agentServiceNames {
		service, err := tx.manager.OpenService(name)
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			continue
		}
		if err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("open service %s before rollback: %w", name, err))
			continue
		}
		if stopErr := stopService(service, serviceStopTimeout); stopErr != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("stop service %s before rollback: %w", name, stopErr))
		}
		_ = service.Close()
	}
	if len(rollbackErrors) > 0 {
		logger.Error("rollback paused because a PrinterMS service could not be proven stopped", slog.Int("errors", len(rollbackErrors)))
		return errors.Join(rollbackErrors...)
	}
	installPlan := rollbackDirectoryPlan{
		name: "install", target: tx.paths.InstallDir, backup: tx.backupInstallDir,
		hadPrevious: tx.hadInstallDir, replacementCreated: tx.createdInstallDir,
		security: tx.installDirSecurity, state: &tx.installRollbackState,
	}
	if err := tx.restoreTransactionDirectory(installPlan); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("restore install directory: %w", err))
	}
	dataPlan := rollbackDirectoryPlan{
		name: "state", target: tx.paths.DataDir, backup: tx.backupDataDir,
		hadPrevious: tx.hadDataDir, replacementCreated: tx.createdDataDir,
		security: tx.dataDirSecurity, state: &tx.dataRollbackState,
	}
	dataRestoreErr := tx.restoreTransactionDirectory(dataPlan)
	if dataRestoreErr != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("restore state directory: %w", dataRestoreErr))
	} else if err := tx.restorePreservedTokenSecurity(); err != nil {
		rollbackErrors = append(rollbackErrors, err)
	}
	filesystemRestored := len(rollbackErrors) == 0
	if err := tx.restoreServicesWithRestart(logger, filesystemRestored); err != nil {
		rollbackErrors = append(rollbackErrors, err)
	}
	if tx.registryMayBeChanged {
		if err := restoreUninstallRegistry(tx.registrySnapshot); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore uninstall registry entry: %w", err))
		}
	}
	if len(rollbackErrors) == 0 {
		if err := config.ReleaseTokenProtectionHold(tx.paths.DataDir); err != nil {
			logger.Warn("the device token protection hold could not be removed after rollback", slog.String("error", RedactSecrets(err.Error())))
		}
	}
	if len(rollbackErrors) == 0 && tx.journalPath != "" {
		if err := os.Remove(tx.journalPath); err != nil && !os.IsNotExist(err) {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("remove completed rollback journal: %w", err))
		}
	}
	logger.Warn("installation transaction rolled back", slog.Int("errors", len(rollbackErrors)))
	return errors.Join(rollbackErrors...)
}

// ADR-0124
func (tx *transaction) discardBackups() error {
	if err := tx.requireCommittedActivationRetired(); err != nil {
		return err
	}
	var errs []error
	if tx.hadInstallDir {
		errs = append(errs, safeRemoveTree(tx.backupInstallDir))
	}
	if tx.hadDataDir {
		if tx.quarantineOldState {
			errs = append(errs, tx.requireQuarantinedState())
		} else {
			errs = append(errs, safeRemoveTree(tx.backupDataDir))
		}
	}
	for _, legacyDir := range tx.legacyInstallDirs {
		errs = append(errs, safeRemoveTree(legacyDir))
	}
	for _, legacyDir := range tx.legacyDataDirs {
		errs = append(errs, safeRemoveTree(legacyDir))
	}
	return errors.Join(errs...)
}

func safeRemoveTree(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !isDirectDirectory(info, path) {
		return fmt.Errorf("refuse recursive removal of non-directory or reparse path %s", path)
	}
	lock, err := lockProtectedTreeForRemoval(path)
	if err != nil {
		return fmt.Errorf("refuse recursive removal outside the protected PrinterMS boundary: %w", err)
	}
	defer lock.close()
	return removeTreeNoFollow(filepath.Clean(path))
}
