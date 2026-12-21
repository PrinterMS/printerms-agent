//go:build windows

package windowsinstaller

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

const maximumInstalledConfigBytes = 256 << 10

type existingInstallation struct {
	configuration config.Config
	token         []byte
}

func CanUpgrade(release ReleaseInfo) bool {
	paths, err := ResolvePaths()
	if err != nil {
		return false
	}
	_, err = loadExistingInstallation(paths, release)
	return err == nil
}

// ADR-0126
func InstalledNewer(release ReleaseInfo) (string, bool) {
	core, ok := installedCollectorVersion()
	if !ok || rejectCoreVersionDowngrade(release.Version, core, true) == nil {
		return "", false
	}
	return core, true
}

// ADR-0126
func IsRepair(release ReleaseInfo) bool {
	core, ok := installedCollectorVersion()
	return ok && isRepair(release.Version, core)
}

func installedCollectorVersion() (string, bool) {
	paths, err := ResolvePaths()
	if err != nil {
		return "", false
	}
	binary, installed, err := installedCollectorBinary(paths)
	if err != nil || !installed {
		return "", false
	}
	core, err := fixedExecutableVersion(binary)
	return core, err == nil
}

func loadExistingInstallation(paths Paths, release ReleaseInfo) (existingInstallation, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return existingInstallation{}, fmt.Errorf("connect to Windows service manager: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(CollectorServiceName)
	if err != nil {
		return existingInstallation{}, fmt.Errorf("open existing PrinterMS service: %w", err)
	}
	serviceConfig, err := service.Config()
	_ = service.Close()
	if err != nil {
		return existingInstallation{}, fmt.Errorf("read existing PrinterMS service: %w", err)
	}
	binaryPath, configPath, ok := parseCollectorServiceCommand(serviceConfig.BinaryPathName)
	if !ok {
		return existingInstallation{}, errors.New("existing PrinterMS service command is invalid")
	}
	binaryPath, ok = knownAgentPath(paths, binaryPath)
	if !ok {
		return existingInstallation{}, errors.New("existing service does not run from a known PrinterMS installation path")
	}
	if err := requireSafeRegularInstalledFile(binaryPath, "existing agent executable"); err != nil {
		return existingInstallation{}, err
	}
	if err := requireSafeRegularInstalledFile(configPath, "existing agent configuration"); err != nil {
		return existingInstallation{}, err
	}
	raw, err := atomicfile.ReadBounded(configPath, maximumInstalledConfigBytes)
	if err != nil {
		return existingInstallation{}, fmt.Errorf("read existing agent configuration: %w", err)
	}
	var configuration config.Config
	if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}), &configuration); err != nil {
		return existingInstallation{}, fmt.Errorf("parse existing agent configuration: %w", err)
	}
	provenance, err := identityProvenanceFromConfig(configuration.ReleaseChannel, configuration.ServerURL)
	if err != nil {
		return existingInstallation{}, fmt.Errorf("validate existing device identity provenance: %w", err)
	}
	if !provenance.matches(release.identityProvenance()) {
		return existingInstallation{}, errors.New("existing agent belongs to a different PrinterMS server")
	}
	if !strings.EqualFold(filepath.Clean(strings.TrimSpace(configuration.DataDir)), filepath.Clean(paths.DataDir)) {
		return existingInstallation{}, errors.New("ticketless update does not migrate a custom legacy state directory")
	}
	if err := requireSafeInstalledDirectory(paths.DataDir, "existing agent state directory"); err != nil {
		return existingInstallation{}, err
	}
	token, err := readFixedDeviceToken(paths.DataDir)
	if err != nil {
		return existingInstallation{}, fmt.Errorf("read existing device identity: %w", err)
	}
	configuration.ServerURL = provenance.ServerURL
	configuration.ReleaseChannel = provenance.Channel
	configuration.EnrollmentCode = ""
	configuration.InstallationTicket = ""
	configuration.DataDir = paths.DataDir
	configuration.RuntimeMode = "native"
	configuration.Updates.Mode = upgradedUpdateMode(configuration.Updates.Mode)
	configuration.Path = ""
	return existingInstallation{configuration: configuration, token: []byte(token)}, nil
}

func firstWindowsCommandArgument(commandLine string) (string, bool) {
	commandLine = strings.TrimSpace(commandLine)
	if !hasBalancedWindowsCommandQuotes(commandLine) {
		return "", false
	}
	arguments, err := windows.DecomposeCommandLine(commandLine)
	if err != nil || len(arguments) == 0 || strings.TrimSpace(arguments[0]) == "" {
		return "", false
	}
	return arguments[0], true
}

func parseCollectorServiceCommand(commandLine string) (binaryPath, configPath string, ok bool) {
	commandLine = strings.TrimSpace(commandLine)
	if !hasBalancedWindowsCommandQuotes(commandLine) {
		return "", "", false
	}
	arguments, err := windows.DecomposeCommandLine(commandLine)
	if err != nil || len(arguments) != 3 || arguments[1] != "--config" {
		return "", "", false
	}
	binaryPath = filepath.Clean(strings.TrimSpace(arguments[0]))
	configPath = filepath.Clean(strings.TrimSpace(arguments[2]))
	if binaryPath == "." || configPath == "." || !strings.EqualFold(configPath, filepath.Join(filepath.Dir(binaryPath), AgentConfigName)) {
		return "", "", false
	}
	return binaryPath, configPath, true
}

func hasBalancedWindowsCommandQuotes(commandLine string) bool {
	inQuotes := false
	backslashes := 0
	for index := 0; index < len(commandLine); index++ {
		switch commandLine[index] {
		case '\\':
			backslashes++
		case '"':
			if backslashes%2 == 0 {
				if inQuotes && index+1 < len(commandLine) && commandLine[index+1] == '"' {
					index++
				} else {
					inQuotes = !inQuotes
				}
			}
			backslashes = 0
		default:
			backslashes = 0
		}
	}
	return !inQuotes
}

func requireSafeRegularInstalledFile(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", label, err)
	}
	if !isDirectRegularFile(info, path) {
		return fmt.Errorf("%s is not a safe regular file", label)
	}
	return nil
}

func requireSafeInstalledDirectory(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", label, err)
	}
	if !isDirectDirectory(info, path) {
		return fmt.Errorf("%s is not a safe directory", label)
	}
	return nil
}
