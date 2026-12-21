//go:build linux

package selfupdate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

const (
	linuxCollectorService = "printerms-agent.service"
	linuxUpdatePathUnit   = "printerms-agent-update.path"
	linuxRollbackDir      = "/var/lib/printerms-agent-update"
)

func RunPrivilegedHelper(plan Plan) error {
	if os.Geteuid() != 0 {
		return errors.New("privileged agent update helper must run as root")
	}
	validated, err := validatePlan(plan)
	if err != nil {
		return err
	}
	root, err := agentupdate.ParseTrustRoot(validated.TrustRootBase64)
	if err != nil {
		return fmt.Errorf("parse embedded update trust root: %w", err)
	}
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return fmt.Errorf("locate systemctl: %w", err)
	}
	paths := markerPaths(linuxRuntimeDir)
	collectorUID, err := validateLinuxUpdateRequest(paths)
	if err != nil {
		return err
	}
	platform := updateHelperPlatform{
		rollbackDir:    linuxRollbackDir,
		owners:         []uint32{collectorUID},
		stopCollector:  func() error { return runSystemctl(systemctl, "stop", linuxCollectorService) },
		startCollector: func() error { return runSystemctl(systemctl, "start", linuxCollectorService) },
	}
	return runUpdateHelper(platform, validated, root, paths)
}

func validateLinuxUpdateRequest(paths updateMarkers) (uint32, error) {
	directory, err := os.Lstat(linuxRuntimeDir)
	if err != nil {
		return 0, fmt.Errorf("inspect update runtime directory: %w", err)
	}
	stat, ok := directory.Sys().(*syscall.Stat_t)
	if !ok || !directory.IsDir() || directory.Mode()&os.ModeSymlink != 0 || directory.Mode().Perm() != 0o700 {
		return 0, errors.New("update runtime directory is not a private real directory")
	}
	for _, path := range []string{paths.request, paths.pending} {
		if !trustedUpdateFile(path, []uint32{stat.Uid}, 0o600) {
			return 0, errors.New("update request failed collector ownership/mode/type validation")
		}
	}
	for _, path := range []string{paths.commit, paths.accepted} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return 0, errors.New("unexpected pre-existing update protocol marker")
		}
	}
	return stat.Uid, nil
}

func runSystemctl(path string, args ...string) error {
	if err := exec.Command(path, args...).Run(); err != nil {
		return fmt.Errorf("systemctl %v: %w", args, err)
	}
	return nil
}
