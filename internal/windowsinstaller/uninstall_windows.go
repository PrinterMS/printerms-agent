//go:build windows

// ADR-0124
package windowsinstaller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
	"github.com/PrinterMS/printerms-agent/internal/windowsmaintenance"
	"github.com/PrinterMS/printerms-agent/internal/winfs"
)

func Uninstall(ctx context.Context, release ReleaseInfo, progress ProgressFunc) (result Result, returnedErr error) {
	if err := requireElevatedWindows10(); err != nil {
		return result, setupError("PMS-U003", setupText("setup.runRemovalWithAdministratorApproval"), err)
	}
	if err := release.Validate(); err != nil {
		return result, setupError("PMS-U004", setupText("setup.theUninstallerSReleaseTrustInformationIsInvalid"), err)
	}
	if err := verifyRunningSetup(release); err != nil {
		return result, setupError("PMS-U004", setupText("setup.windowsCouldNotVerifyTheRunningPrinterMSUninstaller"), err)
	}
	paths, err := ResolvePaths()
	if err != nil {
		return result, setupError("PMS-U001", setupText("setup.theWindowsInstallationFoldersAreUnavailable"), err)
	}
	releaseSetupLock, err := windowsmaintenance.AcquireMachineLock()
	if err != nil {
		return result, setupError("PMS-U005", setupText("setup.anotherPrinterMSInstallationOrRemovalIsAlreadyRunning"), err)
	}
	defer releaseSetupLock()
	logFile, logger, err := openSetupLog(paths, "uninstall")
	if err != nil {
		return result, setupError("PMS-U002", setupText("setup.theRemovalLogCouldNotBeCreated"), err)
	}
	result.LogPath = logFile.Name()
	defer func() { _ = logFile.Close() }()
	defer func() {
		if returnedErr != nil {
			logger.Error("uninstallation failed", slog.String("error", RedactSecrets(diagnosticErrorString(returnedErr))))
		}
	}()
	if err := requireRecoverySafeUninstallerLocation(paths); err != nil {
		return result, setupError("PMS-U015", setupText("setup.startRemovalFromTheWindowsAppsListOrThe"), err)
	}
	if err := createProtectedDirectory(paths.Transactions, systemAdministratorsDirectorySDDL); err != nil {
		return result, setupError("PMS-U015", setupText("setup.theProtectedInstallationWorkspaceIsUnavailableNoLocalFiles"), err)
	}
	if err := recoverInstallerTransactions(ctx, paths, logger); err != nil {
		return result, setupError("PMS-U015", setupText("setup.aPreviouslyInterruptedInstallationCannotBeRecoveredSafelyNo"), err)
	}
	workspaceIdentitySources, err := activationIdentitySources(paths)
	if err != nil {
		return result, setupError("PMS-U015", setupText("setup.deviceIdentitiesInEarlierInstallationWorkspacesCouldNotBe"), err)
	}
	retainedQuarantine, err := protectedQuarantineHasEntries(paths.Quarantine)
	if err != nil {
		return result, setupError("PMS-U015", setupText("setup.theProtectedPrinterMSQuarantineCouldNotBeCheckedSafely"), err)
	}
	report(progress, Progress{Stage: StageUninstall, Percent: 15, Title: setupText("setup.stoppingTheAgent"), Detail: setupText("setup.safelyStoppingTheWindowsServices"), LogPath: result.LogPath})
	manager, err := mgr.Connect()
	if err != nil {
		return result, setupError("PMS-U006", setupText("setup.theWindowsServiceControlManagerIsUnavailable"), err)
	}
	defer func() { _ = manager.Disconnect() }()
	serviceSnapshots := make(map[string]*serviceSnapshot, 3)
	for _, name := range agentServiceNames {
		service, openErr := manager.OpenService(name)
		if errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			serviceSnapshots[name] = nil
			continue
		}
		if openErr != nil {
			return result, setupError("PMS-U007", setupText("setup.theStatusOfThePrinterMSServicesCouldNotBe"), openErr)
		}
		snapshot, snapshotErr := captureServiceSnapshot(service, name)
		_ = service.Close()
		if snapshotErr != nil {
			return result, setupError("PMS-U007", setupText("setup.theStatusOfThePrinterMSServicesCouldNotBe"), snapshotErr)
		}
		if name != CollectorServiceName && snapshot.WasRunning {
			return result, setupError("PMS-U008", setupText("setup.printermsMaintenanceIsStillRunningWaitThenTryRemoval"), fmt.Errorf("privileged helper %s is active", name))
		}
		serviceSnapshots[name] = snapshot
	}
	legacyInstallDirs, legacyDataDirs, err := discoverLegacyArtifacts(paths)
	if err != nil {
		return result, setupError("PMS-U007", setupText("setup.theFoldersOfTheEarlierPrinterMSInstallationCouldNot"), err)
	}
	installedSources, err := installedIdentitySources(paths, legacyDataDirs)
	if err != nil {
		return result, setupError("PMS-U014", setupText("setup.theLocalDeviceIdentitySOriginalPrinterMSChannelOr"), err)
	}
	restoreTx := &transaction{paths: paths, serviceSnapshots: serviceSnapshots, manager: manager}
	if collector := serviceSnapshots[CollectorServiceName]; collector != nil {
		service, openErr := manager.OpenService(CollectorServiceName)
		if openErr != nil {
			return result, setupError("PMS-U009", setupText("setup.thePrinterMSAgentCouldNotBePreparedForA"), openErr)
		}
		if recoveryErr := setServiceRecoveryActions(service, nil, 0); recoveryErr != nil {
			_ = service.Close()
			return result, setupError("PMS-U009", setupText("setup.automaticRestartOfThePrinterMSAgentCouldNotBe"), recoveryErr)
		}
		if recoveryErr := service.SetRecoveryActionsOnNonCrashFailures(false); recoveryErr != nil {
			_ = service.Close()
			_ = restoreTx.restoreServices(logger)
			return result, setupError("PMS-U009", setupText("setup.automaticRestartOfThePrinterMSAgentCouldNotBe"), recoveryErr)
		}
		stopErr := stopService(service, serviceStopTimeout)
		_ = service.Close()
		if stopErr != nil {
			_ = restoreTx.restoreServices(logger)
			return result, setupError("PMS-U009", setupText("setup.thePrinterMSAgentDidNotStopNoLocalFiles"), stopErr)
		}
	}
	for _, name := range helperServiceNames {
		if serviceSnapshots[name] == nil {
			continue
		}
		service, openErr := manager.OpenService(name)
		if openErr != nil {
			_ = restoreTx.restoreServices(logger)
			return result, setupError("PMS-U010", setupText("setup.thePrinterMSMaintenanceServiceCouldNotBeCheckedNo"), openErr)
		}
		stopped, queryErr := serviceIsStopped(service)
		_ = service.Close()
		if queryErr != nil || !stopped {
			_ = restoreTx.restoreServices(logger)
			return result, setupError("PMS-U010", setupText("setup.thePrinterMSMaintenanceServiceIsStillRunningNoLocal"), queryErr)
		}
	}
	identitySources := append(installedSources, workspaceIdentitySources...)
	if _, err := revokeIdentitySources(ctx, logger, identitySources, "", false); err != nil {
		if restoreErr := restoreTx.restoreServices(logger); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("restore services after failed revocation: %w", restoreErr))
		}
		return result, setupError("PMS-U014", setupText("setup.theServerDidNotConfirmRevocationOfTheDevice"), err)
	}
	if err := removeStatusShortcut(); err != nil {
		logger.Warn("status shortcut not removed", slog.String("error", RedactSecrets(err.Error())))
	}
	if err := removeTrayAndStatus(paths); err != nil {
		logger.Warn("tray icon or status folder not fully removed", slog.String("error", err.Error()))
	}
	for _, name := range agentServiceNames {
		if serviceSnapshots[name] == nil {
			continue
		}
		service, openErr := manager.OpenService(name)
		if openErr != nil {
			return result, setupError("PMS-U011", setupText("setup.thePrinterMSServiceCouldNotBeRemovedProgramFiles"), openErr)
		}
		deleteErr := service.Delete()
		_ = service.Close()
		if deleteErr != nil && !errors.Is(deleteErr, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return result, setupError("PMS-U011", setupText("setup.thePrinterMSServiceCouldNotBeRemovedProgramFiles"), deleteErr)
		}
	}
	report(progress, Progress{Stage: StageUninstall, Percent: 60, Title: setupText("setup.removingLocalData"), Detail: setupText("setup.removingTheConfigurationDeviceIdentityAndProgramFiles"), LogPath: result.LogPath})
	var cleanupErrors []error
	for _, target := range append([]string{paths.DataDir, paths.UpdateDir}, legacyDataDirs...) {
		if err := safeRemoveTree(target); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	for _, legacyInstallDir := range legacyInstallDirs {
		if err := safeRemoveTree(legacyInstallDir); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	if err := safeRemoveTree(paths.Transactions); err != nil {
		cleanupErrors = append(cleanupErrors, err)
	}
	if err := errors.Join(cleanupErrors...); err != nil {
		return result, setupError("PMS-U012", setupText("setup.theAgentWasOnlyPartiallyRemovedTheEntryFor"), err)
	}
	if err := removeInstalledPayloadKeepingSetup(paths.InstallDir); err != nil {
		return result, setupError("PMS-U012", setupText("setup.theAgentWasOnlyPartiallyRemovedTheEntryFor"), err)
	}
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, uninstallRegistryKeyPath); err != nil && !errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return result, setupError("PMS-U013", setupText("setup.theProgramWasRemovedButItsEntryInThe"), err)
	}
	if err := removeInstalledSetupAndDirectory(paths.InstallDir); err != nil {
		return result, setupError("PMS-U012", setupText("setup.printermsRemovalCompletedButWindowsCouldNotScheduleThe"), err)
	}
	for _, directory := range []string{paths.UninstallDir, paths.LegacyUninstallDir} {
		if err := removeInstalledSetupAndDirectory(directory); err != nil {
			return result, setupError("PMS-U012", setupText("setup.printermsRemovalCompletedButWindowsCouldNotScheduleTheDetail"), err)
		}
	}
	completionDetail := setupText("setup.verifiedActiveDeviceIdentitiesHaveBeenRevokedTheServices")
	if retainedQuarantine {
		completionDetail = fmt.Sprintf(setupText("setup.theActiveAgentWasRemovedOldStateOfUnknown"), paths.Quarantine)
	}
	logger.Info(
		"local agent removal completed",
		slog.Bool("protected_quarantine_retained", retainedQuarantine),
		slog.String("protected_quarantine_path", paths.Quarantine),
	)
	report(progress, Progress{Stage: StageComplete, Percent: 100, Title: setupText("setup.printermsAgentRemoved"), Detail: completionDetail, LogPath: result.LogPath})
	return result, nil
}

type recoveryActionsService interface {
	ResetRecoveryActions() error
	SetRecoveryActions([]mgr.RecoveryAction, uint32) error
}

func setServiceRecoveryActions(service recoveryActionsService, actions []mgr.RecoveryAction, resetPeriod uint32) error {
	if len(actions) == 0 {
		return service.ResetRecoveryActions()
	}
	return service.SetRecoveryActions(actions, resetPeriod)
}

func protectedQuarantineHasEntries(path string) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !isDirectDirectory(info, path) {
		return false, errors.New("protected quarantine is not a direct directory")
	}
	handle, err := openDirectoryNoFollow(path, false)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(handle) //nolint:errcheck // read-only inspection handle
	canonical, err := canonicalPathFromHandle(handle)
	if err != nil {
		return false, err
	}
	if !managedCanonicalPathMatches(path, canonical) {
		return false, errors.New("protected quarantine uses a path alias")
	}
	descriptor, err := windows.GetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return false, err
	}
	if err := validateAdministratorOnlyDirectoryDescriptor(descriptor, true, true); err != nil {
		return false, fmt.Errorf("validate protected quarantine security: %w", err)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return false, err
	}
	return len(entries) != 0, nil
}

func readFixedDeviceToken(dataDir string) (string, error) {
	path := filepath.Join(dataDir, deviceTokenFile)
	raw, err := readDeviceTokenMarkerNoFollow(path)
	if err != nil {
		return "", err
	}
	return parseDeviceTokenMarker(raw)
}

func validateInstalledDirectory(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return os.ErrNotExist
	}
	if err != nil {
		return err
	}
	if !isDirectDirectory(info, path) {
		return errors.New("refuse removal of unsafe install path")
	}
	return nil
}

func removeInstalledPayloadKeepingSetup(path string) error {
	if err := validateInstalledDirectory(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if isInstalledSetupName(entry.Name()) {
			continue
		}
		target := filepath.Join(path, entry.Name())
		if entry.IsDir() {
			errs = append(errs, safeRemoveTree(target))
			continue
		}
		if err := os.Remove(target); err != nil {
			if scheduleErr := winfs.DeleteOnReboot(target); scheduleErr != nil {
				errs = append(errs, errors.Join(err, scheduleErr))
			}
		}
	}
	return errors.Join(errs...)
}

func removeInstalledSetupAndDirectory(path string) error {
	if err := validateInstalledDirectory(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var errs []error
	for _, name := range []string{windowslayout.MaintenanceExecutableName, windowslayout.LegacyMaintenanceExecutableName} {
		setupPath := filepath.Join(path, name)
		if err := os.Remove(setupPath); err != nil && !os.IsNotExist(err) {
			if scheduleErr := winfs.DeleteOnReboot(setupPath); scheduleErr != nil {
				return errors.Join(err, scheduleErr)
			}
		}
	}
	if err := os.Remove(path); err != nil {
		if scheduleErr := winfs.DeleteOnReboot(path); scheduleErr != nil {
			errs = append(errs, errors.Join(err, scheduleErr))
		}
	}
	return errors.Join(errs...)
}

func isInstalledSetupName(name string) bool {
	return strings.EqualFold(name, windowslayout.MaintenanceExecutableName) || strings.EqualFold(name, windowslayout.LegacyMaintenanceExecutableName)
}
