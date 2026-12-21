//go:build darwin

package selfremove

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/launchdplist"
)

const (
	darwinCollectorLabel = "com.printerms.agent"
	darwinUpdateLabel    = "com.printerms.agent.update"
	darwinHelperLabel    = "com.printerms.agent.decommission"
	darwinHelperWait     = 30 * time.Second
	darwinAckGrace       = 12 * time.Second
	darwinRequestWait    = 2 * time.Second
)

type darwinLayout struct {
	CollectorPlist string
	UpdatePlist    string
	HelperPlist    string
	RuntimeDir     string
	UpdateRoot     string
}

var defaultDarwinLayout = darwinLayout{
	CollectorPlist: "/Library/LaunchDaemons/com.printerms.agent.plist",
	UpdatePlist:    "/Library/LaunchDaemons/com.printerms.agent.update.plist",
	HelperPlist:    "/Library/LaunchDaemons/com.printerms.agent.decommission.plist",
	RuntimeDir:     "/Library/Application Support/PrinterMS/AgentRuntime",
	UpdateRoot:     "/Library/Application Support/PrinterMS/AgentUpdate",
}

type collectorPlist struct {
	UserName         string
	ProgramArguments []string
}

// ADR-0103
func RunPrivilegedHelper(p Plan) error {
	if os.Geteuid() != 0 {
		return errors.New("privileged decommission helper must run as root")
	}
	layout := defaultDarwinLayout
	paths := protocolPaths(layout.RuntimeDir)
	if !waitForRequest(paths.request, darwinRequestWait) {
		return nil
	}
	collector, err := readCollectorPlist(layout.CollectorPlist, 0)
	if err != nil {
		return err
	}
	collectorUID, err := resolveCollectorUID(collector.UserName, launchdplist.LookupUID)
	if err != nil {
		return err
	}
	validated, err := validatePlan(p)
	if err != nil {
		return err
	}
	if err := validateDarwinPlan(validated, collector); err != nil {
		return err
	}
	if err := validateRootOwnedConfig(validated.ConfigPath, 0); err != nil {
		return err
	}
	launchctl, err := exec.LookPath("launchctl")
	if err != nil {
		return fmt.Errorf("locate launchctl: %w", err)
	}
	if err := validateDarwinHelperRequest(layout.RuntimeDir, paths, collectorUID); err != nil {
		return err
	}
	if err := writeMarker(paths.accepted, 0o400); err != nil {
		return fmt.Errorf("acknowledge decommission request: %w", err)
	}
	if err := waitForCommit(paths.commit, collectorUID, darwinHelperWait); err != nil {
		_ = os.Remove(paths.accepted)
		_ = os.Remove(paths.request)
		_ = os.Remove(paths.pending)
		return err
	}
	time.Sleep(darwinAckGrace)
	return cleanupDarwinInstallation(launchctl, layout, validated)
}

func waitForRequest(path string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func readCollectorPlist(path string, trustedOwner uint32) (collectorPlist, error) {
	job, err := launchdplist.ReadTrusted(path, trustedOwner)
	if err != nil {
		return collectorPlist{}, fmt.Errorf("read the collector LaunchDaemon: %w", err)
	}
	return collectorPlist{UserName: job.UserName, ProgramArguments: job.ProgramArguments}, nil
}

func resolveCollectorUID(userName string, lookup func(string) (uint32, error)) (uint32, error) {
	switch userName {
	case "":
		return 0, errors.New("the collector LaunchDaemon names no UserName: re-run install.sh to move the collector to its own account")
	case "root":
		return 0, errors.New("the collector LaunchDaemon runs as root: the privileged decommission helper serves only an unprivileged collector")
	}
	uid, err := lookup(userName)
	if err != nil {
		return 0, fmt.Errorf("resolve the collector account %q: %w", userName, err)
	}
	if uid == 0 {
		return 0, fmt.Errorf("the collector account %q resolves to UID 0", userName)
	}
	return uid, nil
}

// ADR-0103
func validateRootOwnedConfig(path string, trustedOwner uint32) error {
	for _, item := range []struct {
		path      string
		directory bool
	}{{filepath.Dir(path), true}, {path, false}} {
		info, err := os.Lstat(item.path)
		if err != nil {
			return fmt.Errorf("inspect agent config: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		kind, kindOK := "file", info.Mode().IsRegular()
		if item.directory {
			kind, kindOK = "directory", info.IsDir()
		}
		if !ok || !kindOK || info.Mode()&os.ModeSymlink != 0 || stat.Uid != trustedOwner || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("agent config %s is not a %s owned by UID %d and closed to the collector", item.path, kind, trustedOwner)
		}
	}
	return nil
}

// ADR-0103
func validateDarwinPlan(p Plan, c collectorPlist) error {
	if len(c.ProgramArguments) == 0 {
		return errors.New("the collector LaunchDaemon has no program arguments")
	}
	config, ok := launchdplist.Job{ProgramArguments: c.ProgramArguments}.ArgumentAfter("--config")
	if !ok || !filepath.IsAbs(config) {
		return errors.New("the collector LaunchDaemon names no absolute --config path")
	}
	binary := c.ProgramArguments[0]
	if p.BinaryPath == "" || !filepath.IsAbs(binary) || filepath.Clean(p.BinaryPath) != filepath.Clean(binary) {
		return fmt.Errorf("decommission binary %q is not the collector LaunchDaemon program %q", p.BinaryPath, binary)
	}
	if p.ConfigPath == "" || filepath.Clean(p.ConfigPath) != filepath.Clean(config) {
		return fmt.Errorf("decommission config %q is not the collector LaunchDaemon config %q", p.ConfigPath, config)
	}
	if p.DataDir == "" || !filepath.IsAbs(p.DataDir) {
		return errors.New("decommission data directory is missing or relative")
	}
	for _, part := range strings.Split(filepath.ToSlash(p.DataDir), "/") {
		if part == ".." {
			return fmt.Errorf("decommission data directory %q climbs out of its parent", p.DataDir)
		}
	}
	configDir := filepath.Clean(filepath.Dir(config))
	relative, err := filepath.Rel(configDir, filepath.Clean(p.DataDir))
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("decommission data directory %q is not inside the config directory %q", p.DataDir, configDir)
	}
	if isProtectedRemovalRoot(filepath.Clean(p.DataDir)) {
		return fmt.Errorf("refusing to remove protected data directory %q", p.DataDir)
	}
	return nil
}

// ADR-0103
func validateDarwinHelperRequest(runtimeDir string, paths markerPaths, collectorUID uint32) error {
	ownerUID, err := validateHelperRequest(runtimeDir, paths)
	if err != nil {
		return err
	}
	if ownerUID != collectorUID {
		return fmt.Errorf("decommission runtime directory is owned by UID %d, not by the collector UID %d", ownerUID, collectorUID)
	}
	for _, path := range []string{paths.request, paths.pending} {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect decommission marker: %w", err)
		}
		if info.Size() != 0 {
			return errors.New("decommission marker is not empty")
		}
	}
	return nil
}

// ADR-0103
func cleanupDarwinInstallation(launchctl string, layout darwinLayout, p Plan) error {
	var errs []error
	bootout := func(label string) {
		if err := exec.Command(launchctl, "bootout", "system/"+label).Run(); err != nil { //nolint:gosec // fixed launchctl and labels
			errs = append(errs, fmt.Errorf("launchctl bootout system/%s: %w", label, err))
		}
	}
	bootout(darwinCollectorLabel)
	bootout(darwinUpdateLabel)

	for _, path := range []string{layout.CollectorPlist, layout.UpdatePlist, layout.HelperPlist} {
		if err := removeIfPresent(path); err != nil {
			errs = append(errs, err)
		}
	}
	if p.DataDir != "" {
		if err := os.RemoveAll(p.DataDir); err != nil {
			errs = append(errs, fmt.Errorf("remove agent state: %w", err))
		}
	}
	for _, directory := range []string{layout.RuntimeDir, layout.UpdateRoot} {
		if err := os.RemoveAll(directory); err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", directory, err))
		}
	}
	if p.ConfigPath != "" {
		if err := removeIfPresent(p.ConfigPath); err != nil {
			errs = append(errs, err)
		}
		if err := os.Remove(filepath.Dir(p.ConfigPath)); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove empty agent config directory: %w", err))
		}
	}
	if err := removeIfPresent(p.BinaryPath); err != nil {
		errs = append(errs, err)
	}
	bootout(darwinHelperLabel)
	return errors.Join(errs...)
}
