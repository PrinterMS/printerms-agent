//go:build darwin

package selfupdate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/launchdplist"
)

const (
	darwinCollectorLabel = "com.printerms.agent"
	darwinCollectorPlist = "/Library/LaunchDaemons/com.printerms.agent.plist"
	darwinRollbackDir    = "/Library/Application Support/PrinterMS/AgentUpdate"
)

var darwinTeamIDPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// ADR-0103
func RunPrivilegedHelper(plan Plan) error {
	if os.Geteuid() != 0 {
		return errors.New("privileged macOS agent update helper must run as root")
	}
	validated, err := validatePlan(plan)
	if err != nil {
		return err
	}
	root, err := agentupdate.ParseTrustRoot(validated.TrustRootBase64)
	if err != nil {
		return fmt.Errorf("parse embedded update trust root: %w", err)
	}
	collectorUID, err := darwinCollectorUID(darwinCollectorPlist, 0, launchdplist.LookupUID)
	if err != nil {
		return err
	}
	owners := darwinUpdateOwners(collectorUID)
	paths := markerPaths(validated.DataDir)
	if err := validateDarwinUpdateRequest(validated.DataDir, paths, owners); err != nil {
		return err
	}
	launchctl, err := exec.LookPath("launchctl")
	if err != nil {
		return fmt.Errorf("locate launchctl: %w", err)
	}
	platform := updateHelperPlatform{
		rollbackDir:    darwinRollbackDir,
		owners:         owners,
		stopCollector:  func() error { return runDarwinLaunchctl(launchctl, "bootout", "system/"+darwinCollectorLabel) },
		startCollector: func() error { return runDarwinLaunchctl(launchctl, "bootstrap", "system", darwinCollectorPlist) },
		verifyStaged: func(stagedPath string) error {
			return verifyDarwinPlatformTrust(stagedPath, validated.DarwinDeveloperTeamID)
		},
	}
	return runUpdateHelper(platform, validated, root, paths)
}

// ADR-0103
func darwinCollectorUID(plistPath string, trustedOwner uint32, lookup func(string) (uint32, error)) (uint32, error) {
	job, err := launchdplist.ReadTrusted(plistPath, trustedOwner)
	if err != nil {
		return 0, fmt.Errorf("read the collector LaunchDaemon: %w", err)
	}
	if job.UserName == "" || job.UserName == "root" {
		return 0, nil
	}
	uid, err := lookup(job.UserName)
	if err != nil {
		return 0, fmt.Errorf("resolve the collector account %q: %w", job.UserName, err)
	}
	return uid, nil
}

// ADR-0103
func darwinUpdateOwners(collectorUID uint32) []uint32 {
	if collectorUID == 0 {
		return []uint32{0}
	}
	return []uint32{0, collectorUID}
}

// ADR-0103
func verifyDarwinPlatformTrust(candidatePath, expectedTeamID string) error {
	if !darwinTeamIDPattern.MatchString(expectedTeamID) {
		return errors.New("embedded macOS Developer Team ID is missing or invalid")
	}
	codesign := "/usr/bin/codesign"
	if output, err := exec.Command(codesign, "--verify", "--strict", "--verbose=2", candidatePath).CombinedOutput(); err != nil { //nolint:gosec // fixed platform verifier and signed candidate path
		return fmt.Errorf("macOS candidate failed codesign verification: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	output, err := exec.Command(codesign, "--display", "--verbose=4", candidatePath).CombinedOutput() //nolint:gosec // fixed platform verifier and signed candidate path
	if err != nil {
		return fmt.Errorf("read macOS candidate signing identity: %w", err)
	}
	teamID := ""
	for _, line := range strings.Split(string(output), "\n") {
		if value, found := strings.CutPrefix(strings.TrimSpace(line), "TeamIdentifier="); found {
			teamID = value
			break
		}
	}
	if teamID != expectedTeamID {
		return fmt.Errorf("macOS candidate Developer Team ID %q does not match the embedded PrinterMS identity", teamID)
	}
	spctl := "/usr/sbin/spctl"
	if output, err := exec.Command(spctl, "--assess", "--type", "execute", "--verbose=2", candidatePath).CombinedOutput(); err != nil { //nolint:gosec // fixed Gatekeeper assessment and signed candidate path
		return fmt.Errorf("macOS candidate failed Gatekeeper/notarization assessment: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func validateDarwinUpdateRequest(dataDir string, paths updateMarkers, owners []uint32) error {
	if err := validateDarwinUpdateDirectory(dataDir, owners, 0o700); err != nil {
		return err
	}
	if !trustedUpdateFile(paths.request, owners, 0o600) || !trustedUpdateFile(paths.pending, owners, 0o600) {
		return errors.New("macOS update request failed ownership/mode/type validation")
	}
	for _, path := range []string{paths.commit, paths.accepted} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("unexpected pre-existing macOS update marker")
		}
	}
	return nil
}

func runDarwinLaunchctl(path string, arguments ...string) error {
	if err := exec.Command(path, arguments...).Run(); err != nil {
		return fmt.Errorf("launchctl %v: %w", arguments, err)
	}
	return nil
}
