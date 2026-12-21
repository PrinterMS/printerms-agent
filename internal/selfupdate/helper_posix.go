//go:build darwin || linux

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
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/posixfile"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	helperCommitWait    = 60 * time.Second
	probationWait       = 5 * time.Minute
	stagedCandidateName = "printerms-agent.candidate"
	rollbackBinaryName  = "printerms-agent.rollback"
)

type updateMarkers struct {
	request, pending, commit, accepted string
}

func markerPaths(directory string) updateMarkers {
	return updateMarkers{
		request:  filepath.Join(directory, "update.request"),
		pending:  filepath.Join(directory, "update.commit.pending"),
		commit:   filepath.Join(directory, "update.commit"),
		accepted: filepath.Join(directory, "update.accepted"),
	}
}

type updateHelperPlatform struct {
	rollbackDir    string
	owners         []uint32
	stopCollector  func() error
	startCollector func() error
	verifyStaged   func(stagedPath string) error
}

// ADR-0103
func runUpdateHelper(platform updateHelperPlatform, plan Plan, root agentupdate.TrustRoot, paths updateMarkers) error {
	verified, artifact, candidatePath, err := verifyUpdateCandidate(plan, root, platform.owners)
	if err != nil {
		cleanupUpdateMarkers(paths)
		return err
	}
	if err := ensureRootDirectory(platform.rollbackDir); err != nil {
		cleanupUpdateMarkers(paths)
		return err
	}
	stagedPath, err := stageCandidateIn(platform.rollbackDir, 0, candidatePath, platform.owners, artifact)
	if err != nil {
		cleanupUpdateMarkers(paths)
		return err
	}
	if platform.verifyStaged != nil {
		if err := platform.verifyStaged(stagedPath); err != nil {
			_ = os.Remove(stagedPath)
			cleanupUpdateMarkers(paths)
			return err
		}
	}
	if err := writeExclusiveMarker(paths.accepted, 0o400); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("acknowledge signed update request: %w", err)
	}
	if err := waitForCommit(paths.commit, platform.owners, helperCommitWait); err != nil {
		_ = os.Remove(stagedPath)
		cleanupUpdateMarkers(paths)
		return err
	}
	return performUpdate(platform, plan, verified, artifact, candidatePath, stagedPath, paths)
}

// ADR-0103
func verifyUpdateCandidate(plan Plan, root agentupdate.TrustRoot, owners []uint32) (*agentupdate.Verified, agentupdate.Artifact, string, error) {
	manifestPath := root.ManifestPath(filepath.Join(plan.DataDir, "agent-update-manifest.json"))
	raw, err := readTrustedUpdateFile(manifestPath, owners, 0o600, agentupdate.MaxEnvelopeBytes)
	if err != nil {
		return nil, agentupdate.Artifact{}, "", fmt.Errorf("read signed update manifest: %w", err)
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
	if err := validateOwnedDirectory(candidateDirectory, owners, 0o700); err != nil {
		return nil, agentupdate.Artifact{}, "", errors.New("update candidate directory failed ownership/mode/type validation")
	}
	candidatePath := agentupdate.CandidatePath(candidateDirectory, artifact.SHA256)
	if !trustedUpdateFile(candidatePath, owners, 0o600) {
		return nil, agentupdate.Artifact{}, "", errors.New("update candidate failed ownership/mode/type validation")
	}
	if err := validateRootBinary(plan.BinaryPath); err != nil {
		return nil, agentupdate.Artifact{}, "", err
	}
	return verified, artifact, candidatePath, nil
}

// ADR-0103
func stageCandidateIn(directory string, directoryOwner uint32, candidatePath string, owners []uint32, artifact agentupdate.Artifact) (string, error) {
	if err := validatePrivateDirectory(directory, directoryOwner); err != nil {
		return "", err
	}
	stagedPath := filepath.Join(directory, stagedCandidateName)
	_ = os.Remove(stagedPath)
	input, err := openTrustedUpdateFile(candidatePath, owners, 0o600)
	if err != nil {
		return "", fmt.Errorf("open update candidate: %w", err)
	}
	defer func() { _ = input.Close() }()
	if err := atomicCopyFrom(input, stagedPath, 0o700); err != nil {
		return "", fmt.Errorf("stage update candidate: %w", err)
	}
	if err := agentupdate.VerifyCandidateFile(stagedPath, artifact); err != nil {
		_ = os.Remove(stagedPath)
		return "", fmt.Errorf("verify staged update candidate: %w", err)
	}
	return stagedPath, nil
}

func performUpdate(
	platform updateHelperPlatform,
	plan Plan,
	verified *agentupdate.Verified,
	artifact agentupdate.Artifact,
	candidatePath, stagedPath string,
	paths updateMarkers,
) error {
	defer func() { _ = os.Remove(stagedPath) }()
	if err := ensureRootDirectory(platform.rollbackDir); err != nil {
		return err
	}
	backupPath := filepath.Join(platform.rollbackDir, rollbackBinaryName)
	if err := atomicCopy(plan.BinaryPath, backupPath, 0o700); err != nil {
		return fmt.Errorf("stage rollback binary: %w", err)
	}
	oldDigest, err := sha256File(backupPath)
	if err != nil {
		return fmt.Errorf("hash rollback binary: %w", err)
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
		SchemaVersion: 1, Nonce: nonce, TargetVersion: verified.Manifest.Version,
		ManifestSequence: verified.Manifest.Sequence,
	}
	if err := writeRootJSON(filepath.Join(plan.DataDir, probationFileName), probation, 0o444); err != nil {
		return fmt.Errorf("write update probation: %w", err)
	}

	if err := platform.stopCollector(); err != nil {
		cleanupProbation(plan.DataDir)
		return err
	}
	updateErr := func() error {
		if err := agentupdate.VerifyCandidateFile(stagedPath, artifact); err != nil {
			return fmt.Errorf("reverify staged update candidate after service stop: %w", err)
		}
		if err := atomicCopy(stagedPath, plan.BinaryPath, 0o755); err != nil {
			return fmt.Errorf("atomically install update: %w", err)
		}
		if err := verifyBinaryVersion(plan.BinaryPath, verified.Manifest.Version); err != nil {
			return err
		}
		if err := platform.startCollector(); err != nil {
			return err
		}
		return waitForHealthy(plan.DataDir, nonce, verified.Manifest.Version, platform.owners, probationWait)
	}()
	if updateErr == nil {
		_ = os.Remove(backupPath)
		_ = os.Remove(candidatePath)
		cleanupProbation(plan.DataDir)
		cleanupUpdateMarkers(paths)
		return nil
	}

	rollbackErr := rollbackUpdate(platform, plan, backupPath, oldDigest, verified.Manifest)
	_ = os.Remove(candidatePath)
	cleanupProbation(plan.DataDir)
	cleanupUpdateMarkers(paths)
	return errors.Join(updateErr, rollbackErr)
}

func rollbackUpdate(platform updateHelperPlatform, plan Plan, backupPath, expectedDigest string, manifest agentupdate.Manifest) error {
	_ = platform.stopCollector()
	digest, err := sha256File(backupPath)
	if err != nil || digest != expectedDigest {
		return errors.New("rollback binary is missing or changed")
	}
	if err := atomicCopy(backupPath, plan.BinaryPath, 0o755); err != nil {
		return fmt.Errorf("restore rollback binary: %w", err)
	}
	if err := verifyBinaryVersion(plan.BinaryPath, plan.CurrentVersion); err != nil {
		return fmt.Errorf("verify restored rollback binary: %w", err)
	}
	record := rollbackRecord{SchemaVersion: 1, TargetVersion: manifest.Version, ManifestSequence: manifest.Sequence}
	if err := writeRootJSON(filepath.Join(plan.DataDir, rollbackFileName), record, 0o444); err != nil {
		return fmt.Errorf("persist rollback suppression: %w", err)
	}
	if err := platform.startCollector(); err != nil {
		return fmt.Errorf("restart rolled-back collector: %w", err)
	}
	return nil
}

// ADR-0103
func waitForHealthy(dataDir, nonce, version string, owners []uint32, timeout time.Duration) error {
	path := filepath.Join(dataDir, healthyFileName)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if trustedUpdateFile(path, owners, 0o600) {
			raw, err := readTrustedUpdateFile(path, owners, 0o600, protocolMaxBytes)
			if err != nil {
				return err
			}
			var health healthRecord
			if err := strictjson.Decode(raw, &health, protocolMaxBytes, 4); err != nil {
				return err
			}
			if health.SchemaVersion == 1 && health.Nonce == nonce && health.Version == version {
				return nil
			}
			return errors.New("update health acknowledgement does not match probation")
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("updated agent did not complete a backend heartbeat within %s", timeout)
}

func waitForCommit(path string, owners []uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if info, err := os.Lstat(path); err == nil {
			if !trustedUpdateInfo(info, owners, 0o600) {
				return errors.New("update commit failed collector ownership/mode/type validation")
			}
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("update request was not committed within %s", timeout)
}

func trustedUpdateInfo(info os.FileInfo, owners []uint32, mode os.FileMode) bool {
	if !info.Mode().IsRegular() || info.Mode().Perm() != mode {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && slices.Contains(owners, stat.Uid)
}

func trustedUpdateFile(path string, owners []uint32, mode os.FileMode) bool {
	info, err := os.Lstat(path)
	return err == nil && trustedUpdateInfo(info, owners, mode)
}

// ADR-0103
func openTrustedUpdateFile(path string, owners []uint32, mode os.FileMode) (*os.File, error) {
	return posixfile.OpenNoFollow(path, func(info os.FileInfo) bool { return trustedUpdateInfo(info, owners, mode) })
}

func readTrustedUpdateFile(path string, owners []uint32, mode os.FileMode, maximum int) ([]byte, error) {
	return posixfile.ReadNoFollow(path, maximum, func(info os.FileInfo) bool { return trustedUpdateInfo(info, owners, mode) })
}

func validateOwnedDirectory(path string, owners []uint32, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != mode || !slices.Contains(owners, stat.Uid) {
		return errors.New("update directory failed ownership/mode/type validation")
	}
	return nil
}

func validateRootBinary(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		return errors.New("installed agent binary is not a root-owned, non-writable regular file")
	}
	return nil
}

func ensureRootDirectory(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return validatePrivateDirectory(path, 0)
}

func validatePrivateDirectory(path string, owner uint32) error {
	if err := validateOwnedDirectory(path, []uint32{owner}, 0o700); err != nil {
		return errors.New("update rollback directory is not root-owned mode 0700")
	}
	return nil
}

func atomicCopy(source, destination string, mode os.FileMode) error {
	input, err := os.Open(source) //nolint:gosec // prevalidated root-owned staged/rollback/installed path
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	return atomicCopyFrom(input, destination, mode)
}

func atomicCopyFrom(input io.Reader, destination string, mode os.FileMode) error {
	directory := filepath.Dir(destination)
	temporary, err := os.CreateTemp(directory, "."+filepath.Base(destination)+".tmp-*") //nolint:gosec // protected directory
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	remove := true
	defer func() {
		_ = temporary.Close()
		if remove {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(mode); err != nil {
		return err
	}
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
	if err := os.Rename(temporaryPath, destination); err != nil {
		return err
	}
	remove = false
	return syncDirectory(directory)
}

func verifyBinaryVersion(path, expected string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, "--version").Output() //nolint:gosec // threshold-signed exact binary
	if err != nil {
		return fmt.Errorf("execute installed agent version check: %w", err)
	}
	if strings.TrimSpace(string(output)) != expected {
		return fmt.Errorf("installed agent reports version %q, want %q", strings.TrimSpace(string(output)), expected)
	}
	return nil
}

// ADR-0103
func writeRootJSON(path string, value any, mode os.FileMode) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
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
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		return err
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

func syncDirectory(path string) error {
	directory, err := os.Open(path) //nolint:gosec // destination parent directory
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func cleanupProbation(dataDir string) {
	_ = os.Remove(filepath.Join(dataDir, probationFileName))
	_ = os.Remove(filepath.Join(dataDir, healthyFileName))
}

func cleanupUpdateMarkers(paths updateMarkers) {
	for _, path := range []string{paths.accepted, paths.request, paths.pending, paths.commit} {
		_ = os.Remove(path)
	}
}
