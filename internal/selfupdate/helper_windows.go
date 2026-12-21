//go:build windows

package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/windowsmaintenance"
	"github.com/PrinterMS/printerms-agent/internal/winfs"
	"github.com/PrinterMS/printerms-agent/internal/wintrust"
)

const (
	windowsHelperCommitWait     = 60 * time.Second
	windowsProbationWait        = 5 * time.Minute
	windowsDetachedProcess      = 0x00000008
	windowsCreateNoWindow       = 0x08000000
	windowsHelperErrorName      = "agent-update-helper-error.json"
	windowsTransactionErrorName = "agent-update-transaction-error.json"
	windowsCandidateFileName    = "printerms-agent.candidate.exe"
	windowsBackupFileName       = "printerms-agent.rollback.exe"
)

type windowsHelperErrorRecord struct {
	SchemaVersion int    `json:"schema_version"`
	Error         string `json:"error"`
	Code          string `json:"code,omitempty"`
}

func helperFailureCode(err error) string {
	detail := agentupdate.FailureDetail(err)
	if detail == agentupdate.DetailOther {
		return agentupdate.DetailHelperRejected
	}
	return detail
}

type windowsUpdateHelperProgram struct{ plan Plan }

func (program *windowsUpdateHelperProgram) Execute(
	_ []string,
	requests <-chan svc.ChangeRequest,
	changes chan<- svc.Status,
) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	result := make(chan error, 1)
	go func() { result <- RunPrivilegedHelper(program.plan) }()
	current := svc.Status{State: svc.Running}
	changes <- current
	for {
		select {
		case err := <-result:
			if err != nil {
				path := filepath.Join(program.plan.DataDir, windowsHelperErrorName)
				_ = os.Remove(path)
				_ = writeWindowsSystemJSON(path, windowsHelperErrorRecord{SchemaVersion: 1, Error: err.Error(), Code: helperFailureCode(err)})
				return true, 1
			}
			_ = os.Remove(filepath.Join(program.plan.DataDir, windowsHelperErrorName))
			return false, 0
		case request := <-requests:
			if request.Cmd == svc.Interrogate {
				changes <- current
			}
		}
	}
}

func RunPrivilegedHelperMode(plan Plan) error {
	if err := svc.Run(windowsUpdateService, &windowsUpdateHelperProgram{plan: plan}); err != nil {
		return fmt.Errorf("run Windows update helper service: %w", err)
	}
	return nil
}

var windowsIdentityEKUPattern = regexp.MustCompile(`^1\.3\.6\.1\.4\.1\.311\.97\.(?:[0-9]+\.)*[0-9]+$`)

const (
	windowsTrustAuthenticode = "authenticode"
	windowsTrustSHA256       = "sha256"
)

func RunPrivilegedHelper(plan Plan) error {
	if !windowsUpdateProcessIsLocalSystem() {
		return errors.New("privileged agent update helper must run as LocalSystem")
	}
	releaseLock, childLockHandle, err := windowsmaintenance.AcquireMachineLockForChildProcess()
	if err != nil {
		return err
	}
	defer releaseLock()
	validated, err := validatePlan(plan)
	if err != nil {
		return err
	}
	root, err := agentupdate.ParseTrustRoot(validated.TrustRootBase64)
	if err != nil {
		return fmt.Errorf("parse embedded update trust root: %w", err)
	}
	if err := validateWindowsUpdateDirectory(validated.DataDir); err != nil {
		return err
	}
	paths := windowsUpdateProtocolPaths(validated.DataDir)
	if err := validateWindowsUpdateRequest(paths); err != nil {
		return err
	}
	verified, artifact, candidatePath, err := verifyWindowsUpdateCandidate(validated, root)
	if err != nil {
		cleanupWindowsUpdateMarkers(paths)
		return err
	}
	updateRoot, err := secureWindowsUpdateRoot()
	if err != nil {
		cleanupWindowsUpdateMarkers(paths)
		return err
	}
	stagedCandidate := filepath.Join(updateRoot, windowsCandidateFileName)
	backupPath := filepath.Join(updateRoot, windowsBackupFileName)
	if err := copyWindowsUpdateFile(candidatePath, stagedCandidate); err != nil {
		return fmt.Errorf("copy candidate into protected update directory: %w", err)
	}
	if err := agentupdate.VerifyCandidateFile(stagedCandidate, artifact); err != nil {
		return fmt.Errorf("verify protected update candidate: %w", err)
	}
	if err := verifyWindowsCandidateTrust(stagedCandidate, validated, verified.Manifest.Version); err != nil {
		return err
	}
	if err := validateWindowsInstalledBinary(validated.BinaryPath); err != nil {
		return err
	}
	if err := copyWindowsUpdateFile(validated.BinaryPath, backupPath); err != nil {
		return fmt.Errorf("stage protected rollback binary: %w", err)
	}
	backupDigest, err := sha256File(backupPath)
	if err != nil {
		return fmt.Errorf("hash protected rollback binary: %w", err)
	}
	if err := writeWindowsSystemMarker(paths.accepted); err != nil {
		return fmt.Errorf("acknowledge signed Windows update: %w", err)
	}
	if err := waitForWindowsUpdateMarker(paths.commit, windowsHelperCommitWait, collectorOwnsWindowsUpdateFile); err != nil {
		cleanupWindowsUpdateMarkers(paths)
		return err
	}
	return armWindowsUpdateTransaction(validated, verified.Manifest, artifact, candidatePath, backupDigest, updateRoot, paths, childLockHandle)
}

func verifyWindowsCandidateTrust(candidatePath string, plan Plan, expectedVersion string) error {
	switch plan.WindowsArtifactTrustMode {
	case windowsTrustAuthenticode:
		if err := verifyWindowsAuthenticode(candidatePath, plan.WindowsSignerIdentityEKU); err != nil {
			return err
		}
	case windowsTrustSHA256:
	default:
		return errors.New("embedded Windows artifact trust mode is missing or invalid")
	}
	return verifyWindowsCandidateVersion(candidatePath, expectedVersion)
}

func verifyWindowsAuthenticode(candidatePath, identityEKU string) error {
	if !windowsIdentityEKUPattern.MatchString(identityEKU) {
		return errors.New("embedded Windows signer identity EKU is missing or invalid")
	}
	if err := wintrust.VerifyExecutable(candidatePath, identityEKU); err != nil {
		return agentupdate.WithDetail(agentupdate.DetailSignature, fmt.Errorf("Windows candidate failed pinned Authenticode verification: %w", err))
	}
	return nil
}

func verifyWindowsCandidateVersion(candidatePath, expectedVersion string) error {
	versionContext, versionCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer versionCancel()
	output, err := exec.CommandContext(versionContext, candidatePath, "--version").Output() //nolint:gosec // exact threshold-signed and hash-verified candidate
	if err != nil || strings.TrimSpace(string(output)) != expectedVersion {
		return fmt.Errorf("Windows candidate version proof does not match signed target %q", expectedVersion)
	}
	return nil
}

func validateWindowsUpdateRequest(paths windowsUpdateMarkers) error {
	if !collectorOwnsWindowsUpdateFile(paths.request) || !collectorOwnsWindowsUpdateFile(paths.pending) {
		return errors.New("Windows update request failed service-SID ownership/type validation")
	}
	for _, path := range []string{paths.commit, paths.accepted, paths.armed} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("unexpected pre-existing Windows update protocol marker")
		}
	}
	return nil
}

func verifyWindowsUpdateCandidate(plan Plan, root agentupdate.TrustRoot) (*agentupdate.Verified, agentupdate.Artifact, string, error) {
	manifestPath := root.ManifestPath(filepath.Join(plan.DataDir, "agent-update-manifest.json"))
	if !collectorOwnsWindowsUpdateFile(manifestPath) {
		return nil, agentupdate.Artifact{}, "", errors.New("signed update manifest failed service-SID ownership/type validation")
	}
	raw, err := readWindowsUpdateFile(manifestPath, agentupdate.MaxEnvelopeBytes)
	if err != nil {
		return nil, agentupdate.Artifact{}, "", err
	}
	verified, err := agentupdate.Verify(raw, root, time.Now().UTC())
	if err != nil {
		return nil, agentupdate.Artifact{}, "", fmt.Errorf("verify signed update manifest: %w", err)
	}
	newer, err := agentupdate.IsNewerVersion(plan.CurrentVersion, verified.Manifest.Version)
	if err != nil || !newer {
		return nil, agentupdate.Artifact{}, "", fmt.Errorf("signed update target %q is not newer than running %q", verified.Manifest.Version, plan.CurrentVersion)
	}
	artifact, found := verified.ArtifactFor(runtime.GOOS, runtime.GOARCH)
	if !found {
		return nil, agentupdate.Artifact{}, "", fmt.Errorf("signed update has no artifact for %s_%s", runtime.GOOS, runtime.GOARCH)
	}
	candidateDirectory := filepath.Join(plan.DataDir, "agent-update-candidates")
	if err := validateWindowsCollectorDirectory(candidateDirectory); err != nil {
		return nil, agentupdate.Artifact{}, "", err
	}
	candidatePath := agentupdate.CandidatePath(candidateDirectory, artifact.SHA256)
	if !collectorOwnsWindowsUpdateFile(candidatePath) {
		return nil, agentupdate.Artifact{}, "", errors.New("update candidate failed service-SID ownership/type validation")
	}
	if err := agentupdate.VerifyCandidateFile(candidatePath, artifact); err != nil {
		return nil, agentupdate.Artifact{}, "", err
	}
	return verified, artifact, candidatePath, nil
}

func validateWindowsCollectorDirectory(path string) error {
	if err := validateWindowsUpdateDirectory(path); err != nil {
		return err
	}
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\`+windowsCollectorService)
	if err != nil {
		return err
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || descriptor == nil {
		return errors.New("read Windows candidate directory owner")
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(sid) {
		return errors.New("Windows candidate directory is not collector service-SID owned")
	}
	return nil
}

func secureWindowsUpdateRoot() (string, error) {
	programData := strings.TrimSpace(os.Getenv("ProgramData"))
	if programData == "" || !filepath.IsAbs(programData) || strings.ContainsAny(programData, "\r\n") {
		return "", errors.New("Windows ProgramData path is unavailable")
	}
	parent := filepath.Join(filepath.Clean(programData), "PrinterMS")
	root := filepath.Join(parent, "AgentUpdate")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	for _, directory := range []string{parent, root} {
		if err := validateWindowsUpdateDirectoryOwner(directory); err != nil {
			return "", err
		}
	}
	systemRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if systemRoot == "" || !filepath.IsAbs(systemRoot) || strings.ContainsAny(systemRoot, "\r\n") {
		return "", errors.New("Windows SystemRoot path is unavailable")
	}
	icacls := filepath.Join(filepath.Clean(systemRoot), "System32", "icacls.exe")
	command := exec.Command(icacls, root, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F") //nolint:gosec // fixed system binary and fixed ACL principals
	if output, err := command.CombinedOutput(); err != nil {
		return "", fmt.Errorf("restrict protected update directory ACL: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return root, validateWindowsUpdateDirectoryOwner(root)
}

// ADR-0103
func validateWindowsUpdateDirectoryOwner(path string) error {
	if err := validateWindowsUpdateDirectory(path); err != nil {
		return err
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || descriptor == nil {
		return fmt.Errorf("read protected update directory owner for %s: %w", path, err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil || !trustedWindowsUpdateOwner(owner) {
		return fmt.Errorf("refuse protected update directory %s with an owner other than SYSTEM or Administrators", path)
	}
	return nil
}

func trustedWindowsUpdateOwner(owner *windows.SID) bool {
	if owner == nil || !owner.IsValid() {
		return false
	}
	return owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

func validateWindowsInstalledBinary(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("installed Windows agent is not a real regular file")
	}
	attributes, err := windowsUpdateFileAttributes(path)
	if err != nil || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("installed Windows agent is a reparse point or cannot be verified")
	}
	if err := validateWindowsUpdateDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("validate Windows install directory: %w", err)
	}
	return nil
}

func armWindowsUpdateTransaction(
	plan Plan,
	manifest agentupdate.Manifest,
	artifact agentupdate.Artifact,
	originalCandidate, backupDigest, updateRoot string,
	paths windowsUpdateMarkers,
	childLockHandle windows.Handle,
) error {
	if childLockHandle == 0 {
		return errors.New("Windows update transaction has no inherited maintenance lock")
	}
	nonce, err := randomNonce()
	if err != nil {
		return err
	}
	for _, path := range []string{
		filepath.Join(plan.DataDir, healthyFileName), filepath.Join(plan.DataDir, probationFileName),
		filepath.Join(plan.DataDir, rollbackFileName),
	} {
		_ = os.Remove(path)
	}
	probation := probationRecord{
		SchemaVersion: 1, Nonce: nonce, TargetVersion: manifest.Version, ManifestSequence: manifest.Sequence,
	}
	if err := writeWindowsSystemJSON(filepath.Join(plan.DataDir, probationFileName), probation); err != nil {
		return fmt.Errorf("write Windows update probation: %w", err)
	}
	collectorSID, _, _, err := windows.LookupSID("", `NT SERVICE\`+windowsCollectorService)
	if err != nil {
		return fmt.Errorf("resolve collector service SID: %w", err)
	}
	if plan.ConfigPath == "" {
		return errors.New("Windows update transaction requires an absolute configuration path")
	}
	runnerPath := filepath.Join(updateRoot, windowsRunnerFileName)
	transactionPath := filepath.Join(updateRoot, windowsTransactionFileName)
	_ = os.Remove(runnerPath)
	_ = os.Remove(transactionPath)
	if err := copyWindowsUpdateFile(plan.BinaryPath, runnerPath); err != nil {
		return fmt.Errorf("stage native Windows update runner: %w", err)
	}
	runnerDigest, err := sha256File(runnerPath)
	if err != nil || runnerDigest != backupDigest {
		return errors.New("native Windows update runner does not match the installed binary")
	}
	if plan.WindowsArtifactTrustMode == windowsTrustAuthenticode {
		if err := verifyWindowsAuthenticode(runnerPath, plan.WindowsSignerIdentityEKU); err != nil {
			return fmt.Errorf("verify native Windows update runner: %w", err)
		}
	}
	record := windowsTransactionRecord{
		SchemaVersion: 1, HelperPID: os.Getpid(), BinaryPath: plan.BinaryPath,
		ConfigPath: plan.ConfigPath, DataDir: plan.DataDir, CurrentVersion: plan.CurrentVersion,
		TargetVersion: manifest.Version, ManifestSequence: manifest.Sequence,
		CandidateSHA256: artifact.SHA256, BackupSHA256: backupDigest, Nonce: nonce,
		CollectorSID: collectorSID.String(),
	}
	if err := writeWindowsSystemJSON(transactionPath, record); err != nil {
		return fmt.Errorf("write native Windows update transaction: %w", err)
	}
	command := exec.Command(runnerPath, "--config", plan.ConfigPath, "--privileged-update-transaction") //nolint:gosec // fixed signed runner and validated configuration path
	command.SysProcAttr = windowsDetachedUpdateProcessAttributes(childLockHandle)
	if err := command.Start(); err != nil {
		return fmt.Errorf("launch native Windows update transaction: %w", err)
	}
	if err := command.Process.Release(); err != nil {
		return fmt.Errorf("detach protected Windows update transaction: %w", err)
	}
	if err := writeWindowsSystemMarker(paths.armed); err != nil {
		return fmt.Errorf("mark Windows update transaction armed: %w", err)
	}
	_ = os.Remove(originalCandidate)
	return nil
}

func windowsDetachedUpdateProcessAttributes(childLockHandle windows.Handle) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		HideWindow:                 true,
		CreationFlags:              windowsDetachedProcess | windowsCreateNoWindow,
		AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(childLockHandle)},
	}
}

// ADR-0103
const windowsSystemOwnerSDDL = "O:SY"

func writeWindowsSystemMarker(path string) error {
	if err := writeWindowsSystemFile(path, nil); err != nil {
		return err
	}
	if !systemOwnsWindowsUpdateMarker(path) {
		_ = os.Remove(path)
		return errors.New("new Windows update marker is not LocalSystem-owned")
	}
	return nil
}

func writeWindowsSystemJSON(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writeWindowsSystemFile(path, raw)
}

// ADR-0103
func writeWindowsSystemFile(path string, content []byte) error {
	file, err := winfs.CreateWithSDDL(path, windowsSystemOwnerSDDL)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(path)
		}
	}()
	if len(content) > 0 {
		if _, err := file.Write(content); err != nil {
			return err
		}
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	complete = true
	return nil
}

func copyWindowsUpdateFile(source, destination string) error {
	input, err := os.Open(source) //nolint:gosec // prevalidated signed/installed binary path
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	nonce, err := winfs.RandomNonce(16)
	if err != nil {
		return err
	}
	temporaryPath := filepath.Join(filepath.Dir(destination), ".printerms-update-"+nonce+".tmp")
	temporary, err := winfs.CreateWithSDDL(temporaryPath, windowsSystemOwnerSDDL)
	if err != nil {
		return fmt.Errorf("set protected Windows update file owner: %w", err)
	}
	complete := false
	defer func() {
		_ = temporary.Close()
		if !complete {
			_ = os.Remove(temporaryPath)
		}
	}()
	written, err := io.Copy(temporary, io.LimitReader(input, agentupdate.MaxArtifactBytes+1))
	if err != nil {
		return err
	}
	if written == 0 || written > agentupdate.MaxArtifactBytes {
		return fmt.Errorf("update binary size is outside 1..%d", agentupdate.MaxArtifactBytes)
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	_ = os.Remove(destination)
	if err := os.Rename(temporaryPath, destination); err != nil {
		return err
	}
	complete = true
	return nil
}

func readWindowsUpdateFile(path string, maximum int) ([]byte, error) {
	file, err := os.Open(path) //nolint:gosec // fixed validated agent-state path
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maximum {
		return nil, fmt.Errorf("update file exceeds %d bytes", maximum)
	}
	return raw, nil
}

func cleanupWindowsUpdateMarkers(paths windowsUpdateMarkers) {
	for _, path := range []string{paths.accepted, paths.armed, paths.request, paths.pending, paths.commit} {
		_ = os.Remove(path)
	}
}

func windowsUpdateProcessIsLocalSystem() bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && user != nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}
