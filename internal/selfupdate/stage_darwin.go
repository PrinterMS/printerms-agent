//go:build darwin

package selfupdate

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

const darwinStageWait = 10 * time.Second

func Supported() bool { return true }

func stagePlatform(plan Plan) (func() error, error) {
	if err := validateDarwinUpdateDirectory(plan.DataDir, []uint32{uint32(os.Geteuid())}, 0o700); err != nil {
		return nil, err
	}
	paths := markerPaths(plan.DataDir)
	for _, path := range []string{paths.request, paths.pending, paths.commit, paths.accepted} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("clear stale macOS update marker: %w", err)
		}
	}
	if err := writeExclusiveMarker(paths.pending, 0o600); err != nil {
		return nil, fmt.Errorf("prepare macOS update commit: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(paths.pending)
			_ = os.Remove(paths.request)
		}
	}()
	if err := writeExclusiveMarker(paths.request, 0o600); err != nil {
		return nil, fmt.Errorf("request macOS update helper: %w", err)
	}
	deadline := time.Now().Add(darwinStageWait)
	for time.Now().Before(deadline) {
		if trustedUpdateFile(paths.accepted, []uint32{0}, 0o400) {
			cleanup = false
			return func() error {
				if err := os.Rename(paths.pending, paths.commit); err != nil {
					return fmt.Errorf("commit macOS update: %w", err)
				}
				return nil
			}, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, agentupdate.WithDetail(agentupdate.DetailHelperTimeout, fmt.Errorf("privileged macOS update helper did not acknowledge within %s", darwinStageWait))
}

func validateDarwinUpdateDirectory(path string, owners []uint32, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != mode || !slices.Contains(owners, stat.Uid) {
		return errors.New("macOS update directory failed ownership/mode/type validation")
	}
	return nil
}
