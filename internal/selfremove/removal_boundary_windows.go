//go:build windows

package selfremove

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

const (
	windowsAgentExecutableName           = "printerms-agent.exe"
	windowsAgentConfigName               = "agent.json"
	windowsDeviceTokenName               = "device_token"
	maximumWindowsDeviceTokenMarkerBytes = 4 << 10
)

type windowsRemovalRoots struct {
	programFiles    string
	programFilesX86 string
	programData     string
	windows         string
	userProfiles    string
}

// ADR-0103
func validateWindowsRemovalPlan(plan Plan) error {
	roots, err := resolveWindowsRemovalRoots()
	if err != nil {
		return err
	}
	binary := filepath.Clean(plan.BinaryPath)
	installDir := filepath.Dir(binary)
	knownInstall := samePath(installDir, filepath.Join(roots.programFiles, "PrinterMS", "Agent"))
	if roots.programFilesX86 != "" {
		knownInstall = knownInstall || samePath(installDir, filepath.Join(roots.programFilesX86, "PrinterMS", "Agent"))
	}
	if !strings.EqualFold(filepath.Base(binary), windowsAgentExecutableName) {
		return errors.New("Windows agent binary has an unexpected file name")
	}
	if !knownInstall {
		if windowsPathWithin(roots.windows, binary) ||
			windowsPathWithin(roots.programFiles, binary) ||
			(roots.programFilesX86 != "" && windowsPathWithin(roots.programFilesX86, binary)) ||
			windowsPathWithin(roots.userProfiles, binary) || windowsTopLevelDirectory(installDir) {
			return fmt.Errorf("refusing unsafe Windows agent binary path %q", binary)
		}
	}
	if err := requireSafeWindowsRegularFile(binary, "agent binary"); err != nil {
		return err
	}
	if plan.ConfigPath != "" && !samePath(plan.ConfigPath, filepath.Join(installDir, windowsAgentConfigName)) {
		return errors.New("Windows agent configuration is not the fixed sibling of the agent binary")
	}
	if plan.DataDir == "" {
		return nil
	}
	dataDir := filepath.Clean(plan.DataDir)
	if samePath(dataDir, roots.programData) ||
		windowsPathWithin(roots.windows, dataDir) ||
		windowsPathWithin(roots.programFiles, dataDir) ||
		(roots.programFilesX86 != "" && windowsPathWithin(roots.programFilesX86, dataDir)) ||
		windowsPathWithin(roots.userProfiles, dataDir) || windowsTopLevelDirectory(dataDir) {
		return fmt.Errorf("refusing unsafe Windows agent state path %q", dataDir)
	}
	tokenPath := filepath.Join(dataDir, windowsDeviceTokenName)
	if err := requireSafeWindowsRegularFile(tokenPath, "device token marker"); err != nil {
		return fmt.Errorf("state directory is not a proven PrinterMS agent directory: %w", err)
	}
	if err := validateWindowsDeviceTokenMarker(tokenPath); err != nil {
		return fmt.Errorf("state directory is not a proven PrinterMS agent directory: %w", err)
	}
	return nil
}

func resolveWindowsRemovalRoots() (windowsRemovalRoots, error) {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return windowsRemovalRoots{}, fmt.Errorf("resolve Program Files: %w", err)
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return windowsRemovalRoots{}, fmt.Errorf("resolve ProgramData: %w", err)
	}
	windowsRoot, err := windows.KnownFolderPath(windows.FOLDERID_Windows, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return windowsRemovalRoots{}, fmt.Errorf("resolve Windows directory: %w", err)
	}
	userProfiles, err := windows.KnownFolderPath(windows.FOLDERID_UserProfiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return windowsRemovalRoots{}, fmt.Errorf("resolve user profiles directory: %w", err)
	}
	programFilesX86, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX86, windows.KF_FLAG_DEFAULT)
	roots := windowsRemovalRoots{
		programFiles: filepath.Clean(programFiles), programFilesX86: filepath.Clean(programFilesX86),
		programData: filepath.Clean(programData), windows: filepath.Clean(windowsRoot),
		userProfiles: filepath.Clean(userProfiles),
	}
	for label, root := range map[string]string{
		"Program Files": roots.programFiles, "ProgramData": roots.programData,
		"Windows": roots.windows, "user profiles": roots.userProfiles,
	} {
		if !safeWindowsKnownRoot(root) {
			return windowsRemovalRoots{}, fmt.Errorf("Windows returned an unsafe %s path", label)
		}
	}
	if roots.programFilesX86 != "" && !safeWindowsKnownRoot(roots.programFilesX86) {
		roots.programFilesX86 = ""
	}
	return roots, nil
}

func safeWindowsKnownRoot(path string) bool {
	return filepath.IsAbs(path) && !strings.ContainsAny(path, "\r\n") &&
		!samePath(path, filepath.VolumeName(path)+string(filepath.Separator))
}

func windowsPathWithin(root, candidate string) bool {
	root = strings.TrimSuffix(filepath.Clean(root), string(filepath.Separator))
	candidate = filepath.Clean(candidate)
	return strings.EqualFold(root, candidate) ||
		strings.HasPrefix(strings.ToLower(candidate), strings.ToLower(root+string(filepath.Separator)))
}

func windowsTopLevelDirectory(path string) bool {
	volume := filepath.VolumeName(path)
	relative := strings.Trim(strings.TrimPrefix(filepath.Clean(path), volume), string(filepath.Separator))
	return relative == "" || !strings.ContainsAny(relative, `\/`)
}

func requireSafeWindowsRegularFile(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", label, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a regular file", label)
	}
	attributes, err := windowsFileAttributes(path)
	if err != nil || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a reparse point or cannot be verified", label)
	}
	return nil
}

// ADR-0103
func validateWindowsDeviceTokenMarker(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || info.Size() <= 0 || info.Size() > maximumWindowsDeviceTokenMarkerBytes {
		return errors.New("device token marker has an invalid size")
	}
	raw := make([]byte, info.Size())
	if _, err := io.ReadFull(file, raw); err != nil {
		return err
	}
	value, err := config.ParseTokenFile(raw)
	if err != nil {
		return fmt.Errorf("device token marker is not readable: %w", err)
	}
	const prefix = "dca_live_"
	if !strings.HasPrefix(value, prefix) {
		return errors.New("device token marker has an invalid prefix")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	if err != nil || len(decoded) != 32 {
		return errors.New("device token marker has an invalid format")
	}
	return nil
}
