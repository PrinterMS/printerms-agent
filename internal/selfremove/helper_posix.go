//go:build linux || darwin

package selfremove

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type markerPaths struct {
	request  string
	pending  string
	commit   string
	accepted string
}

func protocolPaths(runtimeDir string) markerPaths {
	return markerPaths{
		request:  filepath.Join(runtimeDir, "decommission.request"),
		pending:  filepath.Join(runtimeDir, "decommission.commit.pending"),
		commit:   filepath.Join(runtimeDir, "decommission.commit"),
		accepted: filepath.Join(runtimeDir, "decommission.accepted"),
	}
}

func writeMarker(path string, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	return f.Close()
}

func trustedMarker(info os.FileInfo, uid uint32, mode os.FileMode) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && info.Mode().Perm() == mode && stat.Uid == uid
}

func validateHelperRequest(runtimeDir string, paths markerPaths) (uint32, error) {
	dirInfo, err := os.Lstat(runtimeDir)
	if err != nil {
		return 0, fmt.Errorf("inspect decommission runtime directory: %w", err)
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || dirInfo.Mode().Perm()&0o077 != 0 {
		return 0, fmt.Errorf("decommission runtime directory is not a private real directory")
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("inspect decommission runtime owner")
	}
	for _, path := range []string{paths.request, paths.pending} {
		info, err := os.Lstat(path)
		if err != nil {
			return 0, fmt.Errorf("inspect decommission marker: %w", err)
		}
		if !trustedMarker(info, dirStat.Uid, 0o600) {
			return 0, fmt.Errorf("decommission marker failed owner/mode/type validation")
		}
	}
	if _, err := os.Lstat(paths.commit); !os.IsNotExist(err) {
		return 0, fmt.Errorf("decommission commit marker already exists")
	}
	if _, err := os.Lstat(paths.accepted); !os.IsNotExist(err) {
		return 0, fmt.Errorf("decommission acceptance marker already exists")
	}
	return dirStat.Uid, nil
}

func waitForCommit(path string, ownerUID uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if info, err := os.Lstat(path); err == nil {
			if !trustedMarker(info, ownerUID, 0o600) {
				return fmt.Errorf("decommission commit failed owner/mode/type validation")
			}
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("decommission request was not committed within %s", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

// ADR-0103
func stagePrivilegedHelperAt(runtimeDir string, timeout time.Duration, trustedHelperUID uint32) (platformStage, error) {
	info, err := os.Lstat(runtimeDir)
	if err != nil {
		return platformStage{}, fmt.Errorf("open decommission runtime directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 || stat.Uid != uint32(os.Geteuid()) {
		return platformStage{}, fmt.Errorf("decommission runtime path is not a private collector-owned directory")
	}
	paths := protocolPaths(runtimeDir)
	for _, path := range []string{paths.request, paths.pending, paths.commit, paths.accepted} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return platformStage{}, fmt.Errorf("clear stale decommission marker: %w", err)
		}
	}
	if err := writeMarker(paths.pending, 0o600); err != nil {
		return platformStage{}, fmt.Errorf("prepare decommission commit: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(paths.pending)
			_ = os.Remove(paths.request)
		}
	}()
	if err := writeMarker(paths.request, 0o600); err != nil {
		return platformStage{}, fmt.Errorf("request privileged decommission helper: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		if info, err := os.Lstat(paths.accepted); err == nil && trustedMarker(info, trustedHelperUID, 0o400) {
			cleanup = false
			return platformStage{helperStopsProcess: true, commit: func() error {
				if err := os.Rename(paths.pending, paths.commit); err != nil {
					return fmt.Errorf("commit privileged decommission: %w", err)
				}
				return nil
			}}, nil
		}
		if !time.Now().Before(deadline) {
			return platformStage{}, fmt.Errorf("privileged decommission helper did not acknowledge within %s", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
