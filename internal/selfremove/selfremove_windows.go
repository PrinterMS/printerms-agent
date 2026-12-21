//go:build windows

package selfremove

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/winfs"
)

const (
	cleanupReadyTimeout     = 15 * time.Second
	detachedProcess         = 0x00000008
	createNoWindow          = 0x08000000
	createBreakaway         = 0x01000000
	cleanupDirectorySDDL    = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	windowsSystemMarkerSDDL = "O:SY"
	windowsCollectorService = "printerms-agent"
	windowsHelperService    = "printerms-agent-decommission-helper"
	windowsUpdateService    = "printerms-agent-update-helper"
	windowsStageWait        = 8 * time.Second
	windowsHelperWait       = 30 * time.Second
)

func stageDetachedWindowsCleaner(plan Plan) (platformStage, error) {
	request, helperPath, err := prepareCleanupRequest(plan)
	if err != nil {
		return platformStage{}, err
	}
	encoded, err := encodeCleanupRequest(request)
	if err != nil {
		_ = os.RemoveAll(request.Workspace)
		return platformStage{}, err
	}
	command := exec.Command(helperPath, "--internal-windows-cleanup", encoded)
	command.Dir = request.Workspace
	command.SysProcAttr = detachedSysProcAttr(true)
	startedCommand, err := startDetachedCommand(command)
	if err != nil {
		_ = os.RemoveAll(request.Workspace)
		return platformStage{}, fmt.Errorf("start Windows cleanup helper: %w", err)
	}
	_ = startedCommand.Process.Release()
	if err := waitForMarker(request.ReadyPath, request.Nonce, cleanupReadyTimeout); err != nil {
		return platformStage{}, fmt.Errorf("windows cleanup helper did not become ready (diagnostics: %s): %w", request.LogPath, err)
	}
	return platformStage{commit: func() error {
		if err := writeMarker(request.CommitPath, request.Nonce); err != nil {
			return fmt.Errorf("commit Windows cleanup helper: %w", err)
		}
		return nil
	}}, nil
}

func prepareCleanupRequest(plan Plan) (cleanupRequest, string, error) {
	installDir, err := validateRemovalPath("install directory", filepath.Dir(plan.BinaryPath), false)
	if err != nil {
		return cleanupRequest{}, "", err
	}
	workspace, err := createSecureWorkspace()
	if err != nil {
		return cleanupRequest{}, "", err
	}
	cleanupSucceeded := false
	defer func() {
		if !cleanupSucceeded {
			_ = os.RemoveAll(workspace)
		}
	}()
	helperPath := filepath.Join(workspace, "printerms-cleanup.exe")
	if err := copyExecutable(plan.BinaryPath, helperPath); err != nil {
		return cleanupRequest{}, "", err
	}
	nonce, err := randomNonce()
	if err != nil {
		return cleanupRequest{}, "", err
	}
	request := cleanupRequest{
		ParentPID:  os.Getpid(),
		Plan:       plan,
		InstallDir: installDir,
		Workspace:  workspace,
		ReadyPath:  filepath.Join(workspace, "ready"),
		CommitPath: filepath.Join(workspace, "commit"),
		LogPath:    filepath.Join(workspace, "cleanup.log"),
		Nonce:      nonce,
	}
	request, err = validateCleanupRequest(request)
	if err != nil {
		return cleanupRequest{}, "", err
	}
	cleanupSucceeded = true
	return request, helperPath, nil
}

type windowsMarkerPaths struct {
	request  string
	pending  string
	commit   string
	accepted string
	armed    string
}

func windowsProtocolPaths(dataDir string) windowsMarkerPaths {
	return windowsMarkerPaths{
		request:  filepath.Join(dataDir, "decommission.request"),
		pending:  filepath.Join(dataDir, "decommission.commit.pending"),
		commit:   filepath.Join(dataDir, "decommission.commit"),
		accepted: filepath.Join(dataDir, "decommission.accepted"),
		armed:    filepath.Join(dataDir, "decommission.armed"),
	}
}

// ADR-0083
func stageCleaner(p Plan) (platformStage, error) {
	if err := validateWindowsRemovalPlan(p); err != nil {
		return platformStage{}, err
	}
	stagedCleanup, privilegedErr := stagePrivilegedWindowsCleaner(p)
	if privilegedErr == nil {
		return stagedCleanup, nil
	}
	stagedCleanup, detachedErr := stageDetachedWindowsCleaner(p)
	if detachedErr != nil {
		return platformStage{}, errors.Join(privilegedErr, detachedErr)
	}
	return stagedCleanup, nil
}

// ADR-0083
func stagePrivilegedWindowsCleaner(p Plan) (platformStage, error) {
	if err := validateWindowsDirectory(p.DataDir); err != nil {
		return platformStage{}, err
	}
	paths := windowsProtocolPaths(p.DataDir)
	for _, path := range []string{paths.request, paths.pending, paths.commit, paths.accepted, paths.armed} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return platformStage{}, fmt.Errorf("clear stale Windows decommission marker: %w", err)
		}
	}
	if err := writeWindowsMarker(paths.pending); err != nil {
		return platformStage{}, fmt.Errorf("prepare Windows decommission commit: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(paths.pending)
			_ = os.Remove(paths.request)
		}
	}()
	if err := writeWindowsMarker(paths.request); err != nil {
		return platformStage{}, fmt.Errorf("request Windows decommission helper: %w", err)
	}
	if err := startWindowsHelper(); err != nil {
		return platformStage{}, fmt.Errorf("start Windows decommission helper: %w", err)
	}
	if err := waitForWindowsMarker(paths.accepted, windowsStageWait, systemOwnsWindowsMarker); err != nil {
		return platformStage{}, fmt.Errorf("wait for trusted Windows decommission acceptance: %w", err)
	}
	cleanup = false
	return platformStage{helperStopsProcess: true, commit: func() error {
		if err := os.Rename(paths.pending, paths.commit); err != nil {
			return fmt.Errorf("commit Windows decommission: %w", err)
		}
		if err := waitForWindowsMarker(paths.armed, windowsStageWait, systemOwnsWindowsMarker); err != nil {
			return fmt.Errorf("wait for armed Windows decommission cleanup: %w", err)
		}
		return nil
	}}, nil
}

func validateWindowsDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect Windows state directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("Windows state path is not a real directory")
	}
	attrs, err := windowsFileAttributes(path)
	if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("Windows state directory is a reparse point or cannot be verified")
	}
	return nil
}

func writeWindowsMarker(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// ADR-0083
func writeSystemWindowsMarker(path string) error {
	file, err := winfs.CreateWithSDDL(path, windowsSystemMarkerSDDL)
	if err != nil {
		return err
	}
	return file.Close()
}

func waitForWindowsMarker(path string, timeout time.Duration, trusted func(string) bool) error {
	deadline := time.Now().Add(timeout)
	for {
		if trusted(path) {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("trusted marker did not appear within %s", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func windowsFileAttributes(path string) (uint32, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.GetFileAttributes(p)
}

func regularWindowsMarkerOwnedBy(path string, expected *windows.SID) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	attrs, err := windowsFileAttributes(path)
	if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return false
	}
	owner, _, err := sd.Owner()
	return err == nil && owner != nil && owner.Equals(expected)
}

func systemOwnsWindowsMarker(path string) bool {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	return err == nil && regularWindowsMarkerOwnedBy(path, system)
}

func collectorOwnsWindowsMarker(path string) bool {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\`+windowsCollectorService)
	return err == nil && regularWindowsMarkerOwnedBy(path, sid)
}

func startWindowsHelper() error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()
	name, err := windows.UTF16PtrFromString(windowsHelperService)
	if err != nil {
		return err
	}
	service, err := windows.OpenService(scm, name, windows.SERVICE_START)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(service) }()
	if err := windows.StartService(service, 0, nil); err != nil && err != windows.ERROR_SERVICE_ALREADY_RUNNING {
		return err
	}
	return nil
}

func validateWindowsHelperRequest(paths windowsMarkerPaths) error {
	if !collectorOwnsWindowsMarker(paths.request) || !collectorOwnsWindowsMarker(paths.pending) {
		return fmt.Errorf("Windows decommission request failed service-SID ownership/type validation")
	}
	for _, path := range []string{paths.commit, paths.accepted, paths.armed} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return fmt.Errorf("unexpected pre-existing Windows decommission marker")
		}
	}
	return nil
}

func currentProcessIsLocalSystem() bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && user != nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

// ADR-0083
func stageWindowsCleanup(p Plan) error {
	if err := validateWindowsRemovalPlan(p); err != nil {
		return err
	}
	stagedCleanup, err := stageDetachedWindowsCleaner(p)
	if err != nil {
		return fmt.Errorf("stage protected Windows cleanup: %w", err)
	}
	if err := stagedCleanup.commit(); err != nil {
		return fmt.Errorf("commit protected Windows cleanup: %w", err)
	}
	return nil
}

func createSecureWorkspace() (string, error) {
	securityDescriptor, err := windows.SecurityDescriptorFromString(cleanupDirectorySDDL)
	if err != nil {
		return "", fmt.Errorf("build cleanup workspace ACL: %w", err)
	}
	for range 8 {
		nonce, nonceErr := randomNonce()
		if nonceErr != nil {
			return "", nonceErr
		}
		path := filepath.Join(os.TempDir(), "printerms-decommission-"+nonce[:24])
		pathPointer, pathErr := windows.UTF16PtrFromString(path)
		if pathErr != nil {
			return "", fmt.Errorf("encode cleanup workspace path: %w", pathErr)
		}
		attributes := &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: securityDescriptor,
		}
		if createErr := windows.CreateDirectory(pathPointer, attributes); createErr == nil {
			return path, nil
		} else if createErr != windows.ERROR_ALREADY_EXISTS {
			return "", fmt.Errorf("create protected cleanup workspace: %w", createErr)
		}
	}
	return "", fmt.Errorf("create protected cleanup workspace: random-name collisions exhausted")
}

func copyExecutable(sourcePath, destinationPath string) error {
	source, err := os.Open(sourcePath)
	if err != nil {
		return fmt.Errorf("open agent executable for cleanup copy: %w", err)
	}
	defer func() { _ = source.Close() }()
	destination, err := os.OpenFile(destinationPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return fmt.Errorf("create cleanup executable: %w", err)
	}
	if _, err := io.Copy(destination, source); err != nil {
		_ = destination.Close()
		return fmt.Errorf("copy cleanup executable: %w", err)
	}
	if err := destination.Sync(); err != nil {
		_ = destination.Close()
		return fmt.Errorf("flush cleanup executable: %w", err)
	}
	if err := destination.Close(); err != nil {
		return fmt.Errorf("close cleanup executable: %w", err)
	}
	return nil
}

func randomNonce() (string, error) {
	nonce, err := winfs.RandomNonce(32)
	if err != nil {
		return "", fmt.Errorf("generate cleanup nonce: %w", err)
	}
	return nonce, nil
}

func waitForMarker(path, nonce string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		content, err := os.ReadFile(path)
		if err == nil {
			if strings.TrimSpace(string(content)) != nonce {
				return fmt.Errorf("marker authentication failed")
			}
			return nil
		}
		if !os.IsNotExist(err) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %s", timeout)
}

func writeMarker(path, nonce string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.WriteString(nonce + "\n"); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func detachedSysProcAttr(withBreakaway bool) *syscall.SysProcAttr {
	creationFlags := uint32(createNoWindow)
	if withBreakaway {
		creationFlags |= detachedProcess | createBreakaway
	}
	return &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: creationFlags,
	}
}

// ADR-0083
func startDetachedCommand(command *exec.Cmd) (*exec.Cmd, error) {
	err := command.Start()
	if err == nil {
		return command, nil
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, err
	}
	retry := exec.Command(command.Path, command.Args[1:]...)
	retry.Dir = command.Dir
	retry.Env = command.Env
	retry.Stdin = command.Stdin
	retry.Stdout = command.Stdout
	retry.Stderr = command.Stderr
	retry.SysProcAttr = detachedSysProcAttr(false)
	if retryErr := retry.Start(); retryErr != nil {
		return nil, errors.Join(err, retryErr)
	}
	return retry, nil
}
