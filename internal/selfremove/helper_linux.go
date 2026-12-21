//go:build linux

// ADR-0103
package selfremove

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const (
	collectorService = "printerms-agent.service"
	helperPathUnit   = "printerms-agent-decommission.path"
	helperWait       = 30 * time.Second
	ackGrace         = 12 * time.Second
)

func RunPrivilegedHelper(p Plan) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("privileged decommission helper must run as root")
	}
	validated, err := validatePlan(p)
	if err != nil {
		return err
	}
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return fmt.Errorf("locate systemctl: %w", err)
	}
	paths := protocolPaths(systemdRuntimeDir)
	ownerUID, err := validateHelperRequest(systemdRuntimeDir, paths)
	if err != nil {
		return err
	}
	if err := writeMarker(paths.accepted, 0o400); err != nil {
		return fmt.Errorf("acknowledge decommission request: %w", err)
	}
	if err := waitForCommit(paths.commit, ownerUID, helperWait); err != nil {
		_ = os.Remove(paths.accepted)
		_ = os.Remove(paths.request)
		_ = os.Remove(paths.pending)
		return err
	}

	time.Sleep(ackGrace)
	return cleanupLinuxInstallation(systemctl, validated)
}

func cleanupLinuxInstallation(systemctl string, p Plan) error {
	var errs []error
	run := func(args ...string) {
		if err := exec.Command(systemctl, args...).Run(); err != nil {
			errs = append(errs, fmt.Errorf("systemctl %v: %w", args, err))
		}
	}
	run("disable", collectorService)
	run("stop", collectorService)
	run("disable", "--now", helperPathUnit)
	run("disable", "--now", "printerms-agent-update.path")

	for _, path := range []string{
		"/etc/systemd/system/printerms-agent.service",
		"/lib/systemd/system/printerms-agent.service",
		"/etc/systemd/system/printerms-agent-decommission.service",
		"/lib/systemd/system/printerms-agent-decommission.service",
		"/etc/systemd/system/printerms-agent-decommission.path",
		"/lib/systemd/system/printerms-agent-decommission.path",
		"/etc/systemd/system/printerms-agent-update.service",
		"/lib/systemd/system/printerms-agent-update.service",
		"/etc/systemd/system/printerms-agent-update.path",
		"/lib/systemd/system/printerms-agent-update.path",
	} {
		if err := removeIfPresent(path); err != nil {
			errs = append(errs, err)
		}
	}
	if err := os.RemoveAll(p.DataDir); err != nil {
		errs = append(errs, fmt.Errorf("remove agent state: %w", err))
	}
	if err := os.RemoveAll("/var/lib/printerms-agent-update"); err != nil {
		errs = append(errs, fmt.Errorf("remove agent update rollback state: %w", err))
	}
	if p.ConfigPath != "" {
		if err := removeIfPresent(p.ConfigPath); err != nil {
			errs = append(errs, err)
		}
		configDir := filepath.Dir(p.ConfigPath)
		if samePath(configDir, "/etc/printerms-agent") {
			if err := removeIfPresent(filepath.Join(configDir, "agent.example.json")); err != nil {
				errs = append(errs, err)
			}
		}
		if err := os.Remove(configDir); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove empty agent config directory: %w", err))
		}
	}
	if err := removeIfPresent(p.BinaryPath); err != nil {
		errs = append(errs, err)
	}
	run("daemon-reload")
	return errors.Join(errs...)
}
