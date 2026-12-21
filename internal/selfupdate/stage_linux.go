//go:build linux

package selfupdate

import (
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

const (
	linuxRuntimeDir = "/run/printerms-agent"
	stageWait       = 10 * time.Second
)

func Supported() bool { return true }

func stagePlatform(Plan) (func() error, error) {
	info, err := os.Lstat(linuxRuntimeDir)
	if err != nil {
		return nil, agentupdate.WithDetail(agentupdate.DetailHelperMissing, fmt.Errorf("inspect update runtime directory: %w", err))
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 || stat.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("update runtime path is not a private collector-owned directory")
	}
	paths := markerPaths(linuxRuntimeDir)
	for _, path := range []string{paths.request, paths.pending, paths.commit, paths.accepted} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("clear stale update marker: %w", err)
		}
	}
	if err := writeExclusiveMarker(paths.pending, 0o600); err != nil {
		return nil, fmt.Errorf("prepare update commit: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(paths.pending)
			_ = os.Remove(paths.request)
		}
	}()
	if err := writeExclusiveMarker(paths.request, 0o600); err != nil {
		return nil, fmt.Errorf("request privileged update helper: %w", err)
	}
	deadline := time.Now().Add(stageWait)
	for time.Now().Before(deadline) {
		if trustedUpdateFile(paths.accepted, []uint32{0}, 0o400) {
			cleanup = false
			return func() error {
				if err := os.Rename(paths.pending, paths.commit); err != nil {
					return fmt.Errorf("commit privileged update: %w", err)
				}
				return nil
			}, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, agentupdate.WithDetail(agentupdate.DetailHelperTimeout, fmt.Errorf("privileged update helper did not acknowledge within %s", stageWait))
}
