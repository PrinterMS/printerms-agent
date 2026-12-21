//go:build windows

// ADR-0124
package windowsinstaller

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/PrinterMS/printerms-agent/internal/wintrust"
)

func registerUninstaller(paths Paths, version string, payloadBytes int) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallRegistryKeyPath, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer func() { _ = key.Close() }()
	uninstall := syscall.EscapeArg(paths.UninstallerPath) + " --uninstall"
	quiet := syscall.EscapeArg(paths.UninstallerPath) + " --uninstall --quiet"
	values := map[string]string{
		"DisplayName":          setupText("setup.agentName"),
		"DisplayVersion":       strings.TrimPrefix(version, "v"),
		"Publisher":            "PrinterMS",
		"DisplayIcon":          paths.UninstallerPath + ",0",
		"InstallLocation":      paths.InstallDir,
		"UninstallString":      uninstall,
		"QuietUninstallString": quiet,
		"URLInfoAbout":         "https://printerms.com",
		"HelpLink":             "https://printerms.com/support",
		"InstallDate":          time.Now().Format("20060102"),
	}
	for name, value := range values {
		if err := key.SetStringValue(name, value); err != nil {
			return err
		}
	}
	if err := key.SetDWordValue("NoModify", 1); err != nil {
		return err
	}
	if err := key.SetDWordValue("NoRepair", 1); err != nil {
		return err
	}
	return key.SetDWordValue("EstimatedSize", uint32((payloadBytes+(1<<10)-1)>>10))
}

func stageRecoveryUninstaller(paths Paths, release ReleaseInfo, setupBytes []byte) error {
	if len(setupBytes) == 0 {
		return errors.New("recovery uninstaller payload is empty")
	}
	if err := createProtectedDirectory(paths.UninstallDir, systemAdministratorsDirectorySDDL); err != nil {
		return err
	}
	running, runningErr := executablePath()
	if runningErr != nil || !strings.EqualFold(filepath.Clean(running), filepath.Clean(paths.UninstallerPath)) {
		if err := writeAdministratorOnlyAtomic(paths.UninstallerPath, setupBytes); err != nil {
			return err
		}
	}
	stagedBytes, err := os.ReadFile(paths.UninstallerPath) //nolint:gosec // fixed protected machine path
	if err != nil {
		return err
	}
	digest := sha256.Sum256(setupBytes)
	if err := VerifyPayload(stagedBytes, hex.EncodeToString(digest[:])); err != nil {
		return fmt.Errorf("verify recovery uninstaller bytes: %w", err)
	}
	if !release.Development {
		if err := wintrust.VerifyExecutable(paths.UninstallerPath, release.SignerIdentityEKU); err != nil {
			return fmt.Errorf("verify recovery uninstaller signature: %w", err)
		}
	}
	return applySDDL(paths.UninstallerPath, windows.SE_FILE_OBJECT, systemAdministratorsFileSDDL)
}

func executablePath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Abs(path)
}

func pathInside(path, root string) bool {
	relative, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

func managedMutableRootContaining(path string, paths Paths) (string, bool) {
	managedRoots := []string{paths.InstallDir, paths.DataDir, paths.UpdateDir, paths.InstallerRoot}
	managedRoots = append(managedRoots, paths.LegacyInstallDirs...)
	for _, root := range managedRoots {
		if root != "" && pathInside(path, root) {
			return root, true
		}
	}
	return "", false
}

func requireRecoverySafeUninstallerLocation(paths Paths) error {
	running, err := executablePath()
	if err != nil {
		return err
	}
	if strings.EqualFold(filepath.Clean(running), filepath.Clean(paths.UninstallerPath)) {
		return nil
	}
	if root, managed := managedMutableRootContaining(running, paths); managed {
		return fmt.Errorf("running uninstaller is inside mutable PrinterMS path %s", root)
	}
	return nil
}

func RelaunchProtectedUninstaller(release ReleaseInfo, quiet bool) (bool, error) {
	if err := release.Validate(); err != nil {
		return false, err
	}
	paths, err := ResolvePaths()
	if err != nil {
		return false, err
	}
	running, err := executablePath()
	if err != nil {
		return false, err
	}
	if strings.EqualFold(filepath.Clean(running), filepath.Clean(paths.UninstallerPath)) {
		return false, nil
	}
	if _, managed := managedMutableRootContaining(running, paths); !managed {
		return false, nil
	}
	if _, err := os.Lstat(paths.UninstallerPath); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := validateAdministratorOnlyFile(paths.UninstallerPath); err != nil {
		return false, fmt.Errorf("validate protected uninstaller: %w", err)
	}
	if !release.Development {
		if err := wintrust.VerifyExecutable(paths.UninstallerPath, release.SignerIdentityEKU); err != nil {
			return false, fmt.Errorf("verify protected uninstaller: %w", err)
		}
	}
	arguments := []string{"--uninstall"}
	if quiet {
		arguments = append(arguments, "--quiet")
	}
	command := exec.Command(paths.UninstallerPath, arguments...) //nolint:gosec // fixed Known Folder path, signature verified above
	if err := command.Run(); err != nil {
		return false, err
	}
	return true, nil
}
