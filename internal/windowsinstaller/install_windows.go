//go:build windows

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
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
	"github.com/PrinterMS/printerms-agent/internal/windowsmaintenance"
	"github.com/PrinterMS/printerms-agent/internal/wintrust"
)

const (
	healthCheckTimeout  = 120 * time.Second
	healthStablePeriod  = 5 * time.Second
	serviceStartTimeout = 30 * time.Second
	serviceStopTimeout  = 30 * time.Second
	servicePollPeriod   = 250 * time.Millisecond
)

type Paths struct {
	InstallDir          string
	AgentPath           string
	ConfigPath          string
	UninstallDir        string
	UninstallerPath     string
	LegacyUninstallDir  string
	TrayDir             string
	TrayPath            string
	StatusDir           string
	StatusFile          string
	DataDir             string
	UpdateDir           string
	InstallerRoot       string
	Transactions        string
	Logs                string
	Quarantine          string
	ProgramFilesRoot    string
	ProgramFilesX86Root string
	ProgramDataRoot     string
	UserProfilesRoot    string
	WindowsRoot         string
	LegacyInstallDirs   []string
}

type Result struct {
	LogPath string
}

type transaction struct {
	paths                  Paths
	nonce                  string
	backupInstallDir       string
	backupDataDir          string
	hadInstallDir          bool
	hadDataDir             bool
	createdInstallDir      bool
	createdDataDir         bool
	installRollbackState   rollbackDirectoryState
	dataRollbackState      rollbackDirectoryState
	installDirSecurity     *namedSecuritySnapshot
	dataDirSecurity        *namedSecuritySnapshot
	preservedTokenSecurity *namedSecuritySnapshot
	serviceSnapshots       map[string]*serviceSnapshot
	registrySnapshot       uninstallRegistrySnapshot
	registryMayBeChanged   bool
	legacyInstallDirs      []string
	legacyDataDirs         []string
	previousIdentities     []identitySource
	quarantineOldState     bool
	preserveIdentity       bool
	preservedIdentityHash  string
	activationTokenHash    string
	journalPath            string
	manager                *mgr.Mgr
	committed              bool
}

type serviceSnapshot struct {
	Configuration  mgr.Config             `json:"configuration"`
	WasRunning     bool                   `json:"was_running"`
	Recovery       []mgr.RecoveryAction   `json:"recovery"`
	RecoveryReset  uint32                 `json:"recovery_reset"`
	RecoveryOnFail bool                   `json:"recovery_on_non_crash_failure"`
	Security       *namedSecuritySnapshot `json:"security"`
}

// ADR-0124
func ResolvePaths() (Paths, error) {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve Program Files: %w", err)
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve ProgramData: %w", err)
	}
	if !safeAbsoluteRoot(programFiles) || !safeAbsoluteRoot(programData) {
		return Paths{}, errors.New("Windows returned an unsafe machine-wide folder path")
	}
	programFilesX86, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX86, windows.KF_FLAG_DEFAULT)
	userProfiles, err := windows.KnownFolderPath(windows.FOLDERID_UserProfiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve user profiles directory: %w", err)
	}
	if !safeAbsoluteRoot(userProfiles) {
		return Paths{}, errors.New("Windows returned an unsafe user profiles directory")
	}
	windowsRoot, err := windows.KnownFolderPath(windows.FOLDERID_Windows, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve Windows directory: %w", err)
	}
	if !safeAbsoluteRoot(windowsRoot) {
		return Paths{}, errors.New("Windows returned an unsafe Windows directory")
	}
	installDir := filepath.Join(programFiles, "PrinterMS", "Agent")
	dataDir := windowslayout.AgentDataDirectory(programData)
	installerRoot := windowslayout.InstallerRoot(programData)
	paths := Paths{
		InstallDir:         installDir,
		AgentPath:          filepath.Join(installDir, AgentExecutableName),
		ConfigPath:         filepath.Join(installDir, AgentConfigName),
		UninstallDir:       windowslayout.MaintenanceDirectory(programData),
		UninstallerPath:    windowslayout.MaintenancePath(programData),
		LegacyUninstallDir: windowslayout.LegacyMaintenanceDirectory(programData),
		TrayDir:            windowslayout.TrayDirectory(programFiles),
		TrayPath:           windowslayout.TrayPath(programFiles),
		StatusDir:          windowslayout.StatusDirectory(programData),
		StatusFile:         windowslayout.StatusFile(programData),
		DataDir:            dataDir,
		UpdateDir:          filepath.Join(programData, "PrinterMS", "AgentUpdate"),
		InstallerRoot:      installerRoot,
		Transactions:       filepath.Join(installerRoot, "Transactions"),
		Logs:               filepath.Join(installerRoot, "Logs"),
		Quarantine:         filepath.Join(installerRoot, "Quarantine"),
		ProgramFilesRoot:   programFiles,
		ProgramDataRoot:    programData,
		UserProfilesRoot:   userProfiles,
		WindowsRoot:        windowsRoot,
	}
	if safeAbsoluteRoot(programFilesX86) {
		paths.ProgramFilesX86Root = programFilesX86
		legacyDir := filepath.Join(programFilesX86, "PrinterMS", "Agent")
		if !strings.EqualFold(filepath.Clean(legacyDir), filepath.Clean(installDir)) {
			paths.LegacyInstallDirs = append(paths.LegacyInstallDirs, legacyDir)
		}
	}
	return paths, nil
}

func safeAbsoluteRoot(path string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	return filepath.IsAbs(cleaned) && cleaned != filepath.VolumeName(cleaned)+string(filepath.Separator) && !strings.ContainsAny(cleaned, "\r\n")
}

// ADR-0124
func Install(ctx context.Context, release ReleaseInfo, payload []byte, options InstallOptions, progress ProgressFunc) (result Result, returnedErr error) {
	if err := requireElevatedWindows10(); err != nil {
		return result, setupError("PMS-I003", setupText("setup.runSetupWithAdministratorApprovalOnWindows10Or"), err)
	}
	if err := release.Validate(); err != nil {
		return result, setupError("PMS-I004", setupText("setup.theInstallerSReleaseTrustInformationIsInvalid"), err)
	}
	linkAPI := installLinkAPIFor(release, options.InstallToken)
	installTokenActive := linkAPI != nil
	defer func() { reportInstallSetupFailure(ctx, linkAPI, options.InstallToken, returnedErr) }()
	if err := VerifyPayload(payload, release.AgentSHA256); err != nil {
		return result, setupError("PMS-I006", setupText("setup.theEmbeddedPrinterMSAgentIsDamagedOrDoesNot"), err)
	}
	if err := verifyRunningSetup(release); err != nil {
		return result, setupError("PMS-I012", setupText("setup.windowsCouldNotVerifyTheRunningPrinterMSInstaller"), err)
	}
	paths, err := ResolvePaths()
	if err != nil {
		return result, setupError("PMS-I001", setupText("setup.theWindowsInstallationFoldersAreUnavailable"), err)
	}
	logFile, logger, err := openSetupLog(paths, "install")
	if err != nil {
		return result, setupError("PMS-I002", setupText("setup.theInstallationLogCouldNotBeCreated"), err)
	}
	result.LogPath = logFile.Name()
	defer func() { _ = logFile.Close() }()
	defer func() {
		if returnedErr != nil {
			logger.Error("installation failed", slog.String("error", RedactSecrets(diagnosticErrorString(returnedErr))))
		}
	}()

	report(progress, Progress{Stage: StagePreflight, Percent: 5, Title: setupText("setup.securityCheck"), Detail: setupText("setup.checkingTheInstallerAndTheSystem"), LogPath: result.LogPath})
	logger.Info("setup preflight passed", slog.String("version", release.Version), slog.String("server", release.ServerURL))

	releaseSetupLock, err := windowsmaintenance.AcquireMachineLock()
	if err != nil {
		return result, setupError("PMS-I007", setupText("setup.anotherPrinterMSInstallationOrRemovalIsAlreadyRunning"), err)
	}
	defer releaseSetupLock()
	if err := createProtectedDirectory(paths.Transactions, systemAdministratorsDirectorySDDL); err != nil {
		return result, setupError("PMS-I008", setupText("setup.theProtectedInstallationWorkspaceCouldNotBeCreated"), err)
	}
	if err := recoverInstallerTransactions(ctx, paths, logger); err != nil {
		return result, setupError("PMS-I010", setupText("setup.aPreviouslyInterruptedInstallationCannotBeRecoveredSafely"), err)
	}
	if err := preventAgentDowngrade(paths, release.Version); err != nil {
		return result, setupError("PMS-I004", setupText("setup.setupCannotReplaceTheAgentWithAnOlderVersion"), err)
	}
	existing, existingErr := loadExistingInstallation(paths, release)
	upgrade := existingErr == nil
	repair := upgrade && IsRepair(release)
	if upgrade {
		logger.Info("verified existing installation for identity-preserving native update")
	} else {
		logger.Info("no reusable installation found; this setup activates a new agent with a code",
			slog.String("reason", RedactSecrets(existingErr.Error())))
	}

	workspace, resumed, err := prepareActivationWorkspace(ctx, paths, release, "", payload, logger)
	if err != nil {
		return result, setupError("PMS-I008", setupText("setup.theProtectedInstallationWorkspaceCouldNotBeCreated"), err)
	}
	preserveWorkspace := false
	defer func() {
		if returnedErr != nil && workspace.hasRecoverableState() {
			logger.Warn("preserving resumable activation after installation failure", slog.String("workspace", workspace.Root))
			return
		}
		if preserveWorkspace {
			logger.Warn("preserving committed transaction cleanup journal", slog.String("workspace", workspace.Root))
			return
		}
		if err := safeRemoveTree(workspace.Root); err != nil {
			logger.Warn("could not remove transaction workspace", slog.String("error", err.Error()))
		}
	}()

	report(progress, Progress{Stage: StageVerify, Percent: 16, Title: setupText("setup.verifyingDigitalSignature"), Detail: setupText("setup.verifyingThePrinterMSPublisherSignatureAndSignerIdentity"), LogPath: result.LogPath})
	if !release.Development {
		if err := wintrust.VerifyExecutable(workspace.StagedSetup, release.SignerIdentityEKU); err != nil {
			return result, setupError("PMS-I012", setupText("setup.windowsCouldNotVerifyThePrinterMSInstaller"), err)
		}
		if err := wintrust.VerifyExecutable(workspace.StagedAgent, release.SignerIdentityEKU); err != nil {
			return result, setupError("PMS-I013", setupText("setup.windowsCouldNotVerifyTheEmbeddedPrinterMSAgent"), err)
		}
	}
	verifiedAgent, err := os.ReadFile(workspace.StagedAgent) //nolint:gosec // protected, signature-verified transaction file
	if err != nil {
		return result, setupError("PMS-I013", setupText("setup.theVerifiedPrinterMSAgentCouldNotBeReadBack"), err)
	}
	if err := VerifyPayload(verifiedAgent, release.AgentSHA256); err != nil {
		return result, setupError("PMS-I013", setupText("setup.theVerifiedPrinterMSAgentCouldNotBeReadBack"), err)
	}
	verifiedSetup, err := os.ReadFile(workspace.StagedSetup) //nolint:gosec // protected, signature-verified transaction file
	if err != nil {
		return result, setupError("PMS-I012", setupText("setup.theVerifiedPrinterMSInstallerCouldNotBeReadBack"), err)
	}
	logger.Info("embedded agent Authenticode verification passed", slog.String("sha256", strings.ToLower(release.AgentSHA256)))
	activationDetail := setupText("setup.connectingToPrinterMS")
	activationTitle := setupText("setup.secureActivation")
	if upgrade {
		activationTitle = setupText("setup.preservingTheExistingDeviceIdentity")
		activationDetail = setupText("setup.safelyCheckingTheExistingSettingsAndDeviceIdentity")
	}
	if resumed && !upgrade {
		activationDetail = setupText("setup.resumingTheProtectedActivationStartedEarlier")
	}
	report(progress, Progress{Stage: StageActivation, Percent: 25, Title: activationTitle, Detail: activationDetail, LogPath: result.LogPath})
	releaseProvenance := release.identityProvenance()
	activationConfig := &config.Config{
		ServerURL:      releaseProvenance.ServerURL,
		ReleaseChannel: releaseProvenance.Channel,
		DataDir:        workspace.StateDir,
		RuntimeMode:    "native",
		Updates:        config.UpdateConfig{Mode: newInstallationUpdateMode(options.UpdateMode)},
	}
	var approval deviceauth.Approval
	var token []byte
	approved := false
	if upgrade {
		token = append([]byte(nil), existing.token...)
		approved = true
	} else {
		token, approved, err = workspace.loadApprovedToken()
		if err != nil {
			return result, setupError("PMS-I014", setupText("setup.thePreviouslyApprovedDeviceIdentityCouldNotBeRead"), err)
		}
	}
	if !approved {
		hostname, hostErr := os.Hostname()
		if hostErr != nil || strings.TrimSpace(hostname) == "" {
			hostname = "printerms-agent"
		}
		apiClient := client.New(release.ServerURL, release.Version, setupClientOptions()...)
		authorizationStore := fileAuthorizationStore{path: workspace.AuthorizationPath, tokenPath: workspace.tokenPath()}
		if installTokenActive {
			report(progress, Progress{
				Stage: StageActivation, Percent: 35, Title: setupText("setup.connectingWithTheInstallLink"),
				Detail: setupText("setup.theAgentConnectsToYourServiceProviderAutomatically"), LogPath: result.LogPath,
			})
		}
		activationCtx, endActivation := context.WithCancel(ctx)
		defer endActivation()
		if options.ActivationContext != nil {
			stop := context.AfterFunc(options.ActivationContext, endActivation)
			defer stop()
		}
		if err := deviceauth.ActivatePublic(activationCtx, activationConfig, apiClient, logger, deviceauth.PublicOptions{
			Hostname:       hostname,
			LocalSubnets:   discovery.LocalIPv4Subnets(),
			RequestedCIDRs: options.RequestedCIDRs,
			InstallToken:   options.InstallToken,
			InstallTokenRefused: func(string) {
				installTokenActive = false
				report(progress, Progress{
					Stage: StageActivation, Percent: 35, Title: setupText("setup.waitingForActivation"),
					Detail: setupText("setup.theInstallLinkCanNoLongerBeUsed"), LogPath: result.LogPath,
				})
			},
			Store: authorizationStore,
			Notify: func(notice deviceauth.Notice) {
				report(progress, Progress{
					Stage: StageActivation, Percent: 35, Title: setupText("setup.waitingForActivation"),
					Detail:   activationWaitingDetail(),
					UserCode: notice.UserCode, ExpiresAt: notice.ExpiresAt, LogPath: result.LogPath,
				})
			},
			Approved: func(approved deviceauth.Approval) { approval = approved },
		}); err != nil {
			if errors.Is(err, deviceauth.ErrActivationDenied) {
				return result, setupError("PMS-I015", setupText("setup.aPrinterMSUserDeclinedThisComputerSActivationIf"), err)
			}
			if errors.Is(err, deviceauth.ErrActivationDormant) {
				return result, setupError("PMS-I015", setupText("setup.theAgentWasNotActivatedWithinSevenDaysRestart"), err)
			}
			if errors.Is(err, context.Canceled) {
				return result, setupError("PMS-I016", setupText("setup.installationWasCancelledRestartingSetupResumesTheSameActivation"), err)
			}
			return result, setupError("PMS-I017", setupText("setup.agentActivationDidNotCompleteCheckYourInternetConnection"), err)
		}
		token, approved, err = workspace.loadApprovedToken()
	}
	if err != nil || !approved {
		return result, setupError("PMS-I018", setupText("setup.theApprovedDeviceIdentityCouldNotBeSavedSafely"), err)
	}
	if err := stageRecoveryUninstaller(paths, release, verifiedSetup); err != nil {
		return result, setupError("PMS-I019", setupText("setup.theNativeRecoveryAndRemovalToolsCouldNotBe"), err)
	}

	report(progress, Progress{Stage: StageCommit, Percent: 55, Title: setupText("setup.installing"), Detail: setupText("setup.configuringProgramFilesAndTheWindowsService"), LogPath: result.LogPath})
	tx, err := beginTransaction(paths, workspace, logger, upgrade)
	if err != nil {
		return result, setupError("PMS-I019", setupText("setup.theExistingInstallationCouldNotBePreparedForA"), err)
	}
	defer func() {
		if !tx.committed {
			logAgentFailureDiagnostics(paths, tx.manager, logger)
			report(progress, Progress{Stage: StageRollback, Percent: 90, Title: setupText("setup.rollingBack"), Detail: setupText("setup.restoringThePreviousWorkingState"), LogPath: result.LogPath})
			if rollbackErr := tx.rollback(logger); rollbackErr != nil {
				returnedErr = errors.Join(returnedErr, setupError("PMS-I099", setupText("setup.installationFailedAndThePreviousStateCouldOnlyBe"), rollbackErr))
			}
		}
		if tx.manager != nil {
			_ = tx.manager.Disconnect()
		}
	}()
	configuration := installationConfig(paths, release, existing.configuration, upgrade, options)
	if err := tx.commitFiles(verifiedAgent, token, configuration, upgrade); err != nil {
		return result, setupError("PMS-I020", setupText("setup.thePrinterMSProgramFilesCouldNotBeInstalled"), err)
	}

	report(progress, Progress{Stage: StageService, Percent: 72, Title: setupText("setup.windowsService"), Detail: setupText("setup.creatingTheServiceWithMinimumPrivilegesAndProtectedHelper"), LogPath: result.LogPath})
	if err := tx.configureServices(); err != nil {
		return result, setupError("PMS-I021", setupText("setup.thePrinterMSWindowsServiceCouldNotBeConfigured"), err)
	}
	if err := tx.applyFinalACLs(); err != nil {
		return result, setupError("PMS-I022", setupText("setup.theAccessRulesForPrinterMSFoldersCouldNotBe"), err)
	}
	if err := prepareStatusDirectory(paths); err != nil {
		logger.Warn("public status folder not prepared", slog.String("error", err.Error()))
	}
	if err := tx.prepareRegistryMutation(); err != nil {
		return result, setupError("PMS-I023", setupText("setup.theInstallerSRegistryTransactionCouldNotBeCommitted"), err)
	}
	if err := registerUninstaller(paths, release.Version, len(payload)); err != nil {
		return result, setupError("PMS-I023", setupText("setup.setupCouldNotBeRegisteredInTheWindowsApps"), err)
	}

	report(progress, Progress{Stage: StageHealth, Percent: 84, Title: setupText("setup.checkingConnection"), Detail: setupText("setup.startingTheAgentAndCheckingItsFirstAuthenticatedConnection"), LogPath: result.LogPath})
	if err := os.Remove(filepath.Join(paths.DataDir, "last_authenticated_heartbeat")); err != nil && !os.IsNotExist(err) {
		return result, setupError("PMS-I024", setupText("setup.theAgentSPreviousStatusMarkerCouldNotBe"), err)
	}
	collectorProcessID, err := startCollector(tx.manager)
	if err != nil {
		return result, setupError("PMS-I025", setupText("setup.thePrinterMSAgentWindowsServiceCouldNotBeStarted"), err)
	}
	if err := waitForHealthyAgent(ctx, tx.manager, paths, collectorProcessID); err != nil {
		return result, setupError("PMS-I026", setupText("setup.theAgentStartedButCouldNotConfirmItsConnection"), err)
	}

	if err := tx.markCommitted(); err != nil {
		return result, setupError("PMS-I027", setupText("setup.theSuccessfulInstallationTransactionCouldNotBeFinalizedSafely"), err)
	}
	cleanupPending := false
	if err := tx.finishCommittedTransaction(ctx, workspace, logger); err != nil {
		cleanupPending = true
		preserveWorkspace = true
		logger.Warn("new installation is healthy but committed cleanup remains pending", slog.String("error", RedactSecrets(err.Error())))
	}
	logger.Info("installation completed", slog.String("service", CollectorServiceName), slog.String("version", release.Version), slog.Bool("identity_preserved", upgrade))
	shortcutErr := syncStatusShortcut(ctx, logger, release, token, upgrade)
	trayErr := finishTrayInstallation(paths, release, options, configuration.WindowsTray == config.WindowsTrayDisabled, logger)
	recordDesktopIntegration(paths, trayErr, shortcutErr, logger)
	completeTitle := setupText("setup.printermsAgentInstalled")
	completeDetail := setupText("setup.theAgentIsRunningAndHasEstablishedAnAuthenticated")
	if connected := describeActivationTarget(approval); connected != "" {
		completeDetail = fmt.Sprintf(setupText("setup.theAgentIsRunningAndConnectedTo"), connected)
		if installTokenActive && !upgrade {
			completeDetail = installLinkCompletionDetail(connected)
		}
	}
	if upgrade {
		completeTitle = setupText("setup.printermsAgentUpdated")
		completeDetail = setupText("setup.theNewVersionIsRunningTheExistingDeviceIdentity")
	}
	if repair {
		completeTitle = setupText("setup.printermsAgentRepaired")
		completeDetail = setupText("setup.theAgentWasReinstalledTheExistingDeviceIdentity")
	}
	if cleanupPending {
		completeDetail += setupText("setup.installationSucceededSafeBackgroundCleanupOfAnEarlierLocal")
	}
	if integrationErr := errors.Join(shortcutErr, trayErr); integrationErr != nil {
		logger.Warn("installation completed with an incomplete tray icon or status shortcut; run Setup again to repair it",
			slog.String("error", RedactSecrets(integrationErr.Error())))
		completeDetail += setupText("setup.trayIconOrStatusShortcutIncompleteRunSetupAgain")
	}
	report(progress, Progress{Stage: StageComplete, Percent: 100, Title: completeTitle, Detail: completeDetail, LogPath: result.LogPath})
	return result, nil
}

func requireElevatedWindows10() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("the setup process is not elevated")
	}
	version := windows.RtlGetVersion()
	if version == nil || version.MajorVersion < 10 {
		return errors.New("Windows 10 or newer is required")
	}
	return nil
}

func verifyRunningSetup(release ReleaseInfo) error {
	if release.Development {
		return nil
	}
	path, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve running Setup executable: %w", err)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve absolute Setup executable path: %w", err)
	}
	return wintrust.VerifyExecutable(path, release.SignerIdentityEKU)
}

func preventAgentDowngrade(paths Paths, candidate string) error {
	candidateVersion, err := normalizeSemver(candidate)
	if err != nil {
		return fmt.Errorf("candidate version: %w", err)
	}
	arpVersion, hasARPVersion, err := installedARPVersion()
	if err != nil {
		return err
	}
	if hasARPVersion {
		if err := rejectSemverDowngrade(candidateVersion, arpVersion); err != nil {
			return fmt.Errorf("Apps & Features version: %w", err)
		}
	}

	binaryPath, hasCollector, err := installedCollectorBinary(paths)
	if err != nil {
		return err
	}
	if !hasCollector {
		return nil
	}
	installedCore, err := fixedExecutableVersion(binaryPath)
	if err != nil {
		return fmt.Errorf("read installed agent executable version: %w", err)
	}
	if err := rejectCoreVersionDowngrade(candidateVersion, installedCore, hasARPVersion); err != nil {
		return fmt.Errorf("installed service binary version: %w", err)
	}
	return nil
}

func installedARPVersion() (string, bool, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallRegistryKeyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read installed agent version: %w", err)
	}
	defer func() { _ = key.Close() }()
	installed, _, err := key.GetStringValue("DisplayVersion")
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return "", true, errors.New("installed Apps & Features entry has no DisplayVersion")
	}
	if err != nil {
		return "", true, fmt.Errorf("read installed agent version: %w", err)
	}
	normalized, err := normalizeSemver(installed)
	if err != nil {
		return "", true, fmt.Errorf("installed Apps & Features version is invalid: %w", err)
	}
	return normalized, true, nil
}

func installedCollectorBinary(paths Paths) (string, bool, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return "", false, fmt.Errorf("connect to Windows service manager for downgrade check: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(CollectorServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("open existing PrinterMS service for downgrade check: %w", err)
	}
	defer func() { _ = service.Close() }()
	configuration, err := service.Config()
	if err != nil {
		return "", false, fmt.Errorf("read existing PrinterMS service for downgrade check: %w", err)
	}
	binaryPath, ok := firstWindowsCommandArgument(configuration.BinaryPathName)
	if !ok {
		return "", false, errors.New("existing PrinterMS service command is invalid")
	}
	known, ok := knownAgentPath(paths, binaryPath)
	if !ok {
		return "", false, errors.New("existing PrinterMS service runs from an unknown path")
	}
	if err := requireSafeRegularInstalledFile(known, "existing agent executable"); err != nil {
		return "", false, err
	}
	return known, true, nil
}

func knownAgentPath(paths Paths, binaryPath string) (string, bool) {
	candidates := []string{paths.AgentPath}
	for _, directory := range paths.LegacyInstallDirs {
		candidates = append(candidates, filepath.Join(directory, AgentExecutableName))
	}
	for _, candidate := range candidates {
		if strings.EqualFold(filepath.Clean(binaryPath), filepath.Clean(candidate)) {
			return filepath.Clean(candidate), true
		}
	}
	return "", false
}

func fixedExecutableVersion(path string) (string, error) {
	var ignored windows.Handle
	size, err := windows.GetFileVersionInfoSize(path, &ignored)
	if err != nil || size == 0 || size > 1<<20 {
		return "", errors.New("installed executable has no bounded VERSIONINFO resource")
	}
	buffer := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buffer[0])); err != nil {
		return "", err
	}
	var fixed *windows.VS_FIXEDFILEINFO
	var fixedSize uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&buffer[0]), `\`, unsafe.Pointer(&fixed), &fixedSize); err != nil {
		return "", err
	}
	if fixed == nil || fixedSize < uint32(unsafe.Sizeof(windows.VS_FIXEDFILEINFO{})) || fixed.Signature != 0xFEEF04BD {
		return "", errors.New("installed executable VERSIONINFO is invalid")
	}
	major := fixed.FileVersionMS >> 16
	minor := fixed.FileVersionMS & 0xffff
	patch := fixed.FileVersionLS >> 16
	return fmt.Sprintf("v%d.%d.%d", major, minor, patch), nil
}

func openSetupLog(paths Paths, operation string) (*os.File, *slog.Logger, error) {
	if err := createProtectedDirectory(paths.Logs, systemAdministratorsDirectorySDDL); err != nil {
		return nil, nil, err
	}
	name := fmt.Sprintf("%s-%s.log", operation, time.Now().UTC().Format("20060102T150405Z"))
	path := filepath.Join(paths.Logs, name)
	file, err := atomicfile.CreatePrivateExclusive(path)
	if err != nil {
		return nil, nil, err
	}
	logger := slog.New(slog.NewTextHandler(redactingWriter{destination: file}, &slog.HandlerOptions{Level: slog.LevelInfo}))
	return file, logger, nil
}

// ADR-0124
func installationConfig(paths Paths, release ReleaseInfo, existing config.Config, upgrade bool, options InstallOptions) config.Config {
	configuration := freshInstallationConfig(paths, release)
	if upgrade {
		configuration = existing
	}
	if len(options.RequestedCIDRs) > 0 {
		configuration.CIDRs = append([]string(nil), options.RequestedCIDRs...)
	}
	configuration.Updates.Mode = installUpdateMode(configuration.Updates.Mode, upgrade, options.UpdateMode)
	configuration.StatusFile = paths.StatusFile
	configuration.WindowsTray = installTrayChoice(configuration.WindowsTray, options.TrayChoice)
	return configuration
}

func freshInstallationConfig(paths Paths, release ReleaseInfo) config.Config {
	provenance := release.identityProvenance()
	return config.Config{
		ServerURL:      provenance.ServerURL,
		ReleaseChannel: provenance.Channel,
		DataDir:        paths.DataDir,
		RuntimeMode:    "native",
		Updates:        config.UpdateConfig{Mode: config.UpdateModeAutomatic},
		SNMP:           config.SNMPConfig{Communities: []string{config.DefaultCommunity}, TimeoutSeconds: 2, Retries: 1},
		Discovery:      config.DiscoveryConfig{Concurrency: 64, MaxHosts: 8192},
	}
}
