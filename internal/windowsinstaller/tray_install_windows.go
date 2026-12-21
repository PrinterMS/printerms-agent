//go:build windows

// ADR-0125
package windowsinstaller

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
	"github.com/PrinterMS/printerms-agent/internal/windowsmaintenance"
	"github.com/PrinterMS/printerms-agent/internal/winfs"
	"github.com/PrinterMS/printerms-agent/internal/wintrust"
)

const (
	trayDirectorySDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	trayFileSDDL      = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
)

func statusDirectorySDDL(collectorSID string) string {
	return "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;" + collectorSID + ")(A;;0x1200a9;;;BU)"
}

func prepareStatusDirectory(paths Paths) error {
	serviceSID, _, _, err := windows.LookupSID("", `NT SERVICE\`+CollectorServiceName)
	if err != nil {
		return fmt.Errorf("resolve collector service SID: %w", err)
	}
	if err := createProtectedDirectory(paths.StatusDir, systemAdministratorsDirectorySDDL); err != nil {
		return err
	}
	return applySDDL(paths.StatusDir, windows.SE_FILE_OBJECT, statusDirectorySDDL(serviceSID.String()))
}

func finishTrayInstallation(paths Paths, release ReleaseInfo, options InstallOptions, trayDisabled bool, logger *slog.Logger) error {
	if err := removeInstalledSetupAndDirectory(paths.LegacyUninstallDir); err != nil {
		logger.Warn("earlier maintenance copy not removed", slog.String("error", err.Error()))
	}
	if trayDisabled {
		if err := windowslayout.RemoveTray(paths.ProgramFilesRoot); err != nil {
			logger.Warn("tray icon not fully removed", slog.String("error", err.Error()))
		}
		logger.Info("tray icon left out (windows_tray: disabled)")
		return nil
	}
	if len(options.TrayPayload) == 0 {
		logger.Info("this Setup carries no tray icon; the agent runs without it")
		return nil
	}
	if err := installTray(paths, release, options.TrayPayload); err != nil {
		logger.Warn("tray icon not installed", slog.String("error", RedactSecrets(err.Error())))
		return fmt.Errorf("install the tray icon: %w", err)
	}
	if err := windowslayout.SetTrayRunValue(paths.ProgramFilesRoot); err != nil {
		logger.Warn("tray icon will not start at sign-in", slog.String("error", err.Error()))
		return fmt.Errorf("register the tray icon to start at sign-in: %w", err)
	}
	logger.Info("tray icon installed", slog.String("path", paths.TrayPath))
	if options.StartTray {
		startTrayForSignedInUser(paths, logger)
	}
	return nil
}

func installTray(paths Paths, release ReleaseInfo, executable []byte) error {
	if err := createProtectedDirectory(paths.TrayDir, systemAdministratorsDirectorySDDL); err != nil {
		return err
	}
	if err := applySDDL(paths.TrayDir, windows.SE_FILE_OBJECT, trayDirectorySDDL); err != nil {
		return fmt.Errorf("open the tray folder to users: %w", err)
	}
	temporary, err := atomicfile.CreatePrivateTempWithWindowsSDDL(paths.TrayDir, "."+windowslayout.TrayExecutableName+".tmp-", trayFileSDDL)
	if err != nil {
		return fmt.Errorf("create the tray file: %w", err)
	}
	temporaryPath := temporary.Name()
	committed := false
	defer func() {
		_ = temporary.Close()
		if !committed {
			_ = os.Remove(temporaryPath)
		}
	}()
	if _, err := temporary.Write(executable); err != nil {
		return fmt.Errorf("write the tray file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync the tray file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close the tray file: %w", err)
	}
	if !release.Development {
		if err := wintrust.VerifyExecutable(temporaryPath, release.SignerIdentityEKU); err != nil {
			return fmt.Errorf("verify the tray signature: %w", err)
		}
	}
	if err := windowslayout.RetireFile(paths.TrayPath); err != nil {
		return fmt.Errorf("move the earlier tray aside: %w", err)
	}
	if err := winfs.Replace(temporaryPath, paths.TrayPath); err != nil {
		return fmt.Errorf("install the tray file: %w", err)
	}
	committed = true
	windowslayout.RemoveRetiredFiles(paths.ProgramFilesRoot)
	return nil
}

func startTrayForSignedInUser(paths Paths, logger *slog.Logger) {
	if !runsForSignedInUser() {
		return
	}
	explorer := filepath.Join(paths.WindowsRoot, "explorer.exe")
	if err := exec.Command(explorer, paths.TrayPath).Start(); err != nil { //nolint:gosec // fixed Known Folder paths
		logger.Info("tray icon will appear at the next sign-in", slog.String("error", err.Error()))
	}
}

func removeTrayAndStatus(paths Paths) error {
	return errors.Join(
		windowslayout.RemoveTray(paths.ProgramFilesRoot),
		windowslayout.RemoveStatusDirectory(paths.ProgramDataRoot),
	)
}

func RestartCollector(release ReleaseInfo) error {
	if err := requireElevatedWindows10(); err != nil {
		return err
	}
	if err := release.Validate(); err != nil {
		return err
	}
	if err := verifyRunningSetup(release); err != nil {
		return err
	}
	releaseLock, err := windowsmaintenance.AcquireMachineLock()
	if err != nil {
		return fmt.Errorf("another PrinterMS installation, update or removal is running: %w", err)
	}
	defer releaseLock()
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows service manager: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(CollectorServiceName)
	if err != nil {
		return fmt.Errorf("open the PrinterMS service: %w", err)
	}
	stopErr := stopService(service, serviceStopTimeout)
	_ = service.Close()
	if stopErr != nil {
		return fmt.Errorf("stop the PrinterMS service: %w", stopErr)
	}
	if _, err := startCollector(manager); err != nil {
		return fmt.Errorf("start the PrinterMS service: %w", err)
	}
	return nil
}
