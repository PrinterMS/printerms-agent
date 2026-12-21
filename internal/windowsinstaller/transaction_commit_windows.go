//go:build windows

package windowsinstaller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

// ADR-0124
func (tx *transaction) finishCommittedTransaction(ctx context.Context, workspace activationWorkspace, logger *slog.Logger) error {
	if !tx.committed {
		return errors.New("installation transaction is not committed")
	}
	if err := config.ReleaseTokenProtectionHold(tx.paths.DataDir); err != nil {
		logger.Warn("the device token protection hold could not be removed", slog.String("error", RedactSecrets(err.Error())))
	}
	if err := tx.retireCommittedActivationState(workspace); err != nil {
		return fmt.Errorf("retire committed activation state: %w", err)
	}
	if err := tx.quarantineUnprovenancedState(logger); err != nil {
		return fmt.Errorf("quarantine previous device identity: %w", err)
	}
	if err := tx.revokePreviousIdentity(ctx, logger); err != nil {
		return fmt.Errorf("revoke previous device identity: %w", err)
	}
	if err := tx.discardBackups(); err != nil {
		return fmt.Errorf("discard committed rollback state: %w", err)
	}
	if err := tx.finalizeCommittedWorkspace(workspace); err != nil {
		return fmt.Errorf("finalize committed transaction workspace: %w", err)
	}
	return nil
}

func (tx *transaction) finalizeCommittedWorkspace(workspace activationWorkspace) error {
	expectedRoot := filepath.Join(tx.paths.Transactions, tx.nonce)
	if !validTransactionName(tx.nonce) || !strings.EqualFold(filepath.Clean(workspace.Root), filepath.Clean(expectedRoot)) ||
		!strings.EqualFold(filepath.Clean(tx.journalPath), filepath.Join(filepath.Clean(expectedRoot), commitJournalFile)) {
		return errors.New("committed transaction workspace cannot be finalized outside its journal root")
	}
	workspace = activationWorkspaceForRoot(expectedRoot)
	if err := removeKnownAdministratorOnlyTemps(workspace.StateDir, deviceTokenFile); err != nil {
		return err
	}
	for _, path := range []string{workspace.StagedAgent, workspace.StagedSetup} {
		if err := removeProtectedTransactionFile(path); err != nil {
			return err
		}
	}
	if err := removeKnownAdministratorOnlyTemps(
		workspace.Root,
		AgentExecutableName,
		stagedSetupFile,
		activationResumeFile,
		activationAuthorizationFile,
		commitJournalFile,
	); err != nil {
		return err
	}
	for _, directory := range []string{workspace.StateDir, filepath.Dir(workspace.StateDir)} {
		if err := os.Remove(directory); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove empty committed activation directory: %w", err)
		}
	}
	entries, err := os.ReadDir(workspace.Root)
	if err != nil {
		return err
	}
	if len(entries) != 1 || entries[0].Name() != commitJournalFile || entries[0].IsDir() {
		return errors.New("committed transaction workspace contains an unknown artifact")
	}
	if err := removeProtectedTransactionFile(tx.journalPath); err != nil {
		return err
	}
	if err := os.Remove(workspace.Root); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove empty committed transaction workspace: %w", err)
	}
	return nil
}

func removeKnownAdministratorOnlyTemps(directory string, baseNames ...string) error {
	entries, err := os.ReadDir(directory)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		temporaryBaseName, isAdministratorOnlyTemporary := administratorOnlyTemporaryBaseName(entry.Name())
		if !isAdministratorOnlyTemporary || !slices.Contains(baseNames, temporaryBaseName) {
			continue
		}
		if err := removeProtectedTransactionFile(filepath.Join(directory, entry.Name())); err != nil {
			return fmt.Errorf("remove interrupted administrator-only replacement: %w", err)
		}
	}
	return nil
}

func (tx *transaction) retireCommittedActivationState(workspace activationWorkspace) error {
	if !tx.committed {
		return errors.New("activation state can only be retired after commit")
	}
	expectedRoot := filepath.Join(tx.paths.Transactions, tx.nonce)
	if !validTransactionName(tx.nonce) || !strings.EqualFold(filepath.Clean(workspace.Root), filepath.Clean(expectedRoot)) ||
		!strings.EqualFold(filepath.Clean(tx.journalPath), filepath.Join(filepath.Clean(expectedRoot), commitJournalFile)) {
		return errors.New("committed activation workspace does not match its transaction journal")
	}
	workspace = activationWorkspaceForRoot(expectedRoot)
	approvedToken, approved, err := workspace.loadApprovedToken()
	if err != nil {
		return err
	}
	if approved {
		if !sha256Pattern.MatchString(tx.activationTokenHash) ||
			!constantTimeStringEqual(hashInstallerSecret(string(approvedToken)), strings.ToLower(tx.activationTokenHash)) {
			return errors.New("committed activation identity does not match its transaction journal")
		}
		if _, err := readFixedDeviceToken(tx.paths.DataDir); err != nil {
			return fmt.Errorf("read committed installed identity: %w", err)
		}
		if err := removeProtectedTransactionFile(workspace.tokenPath()); err != nil {
			return fmt.Errorf("remove committed activation token copy: %w", err)
		}
	}
	for _, path := range []string{workspace.AuthorizationPath, workspace.ResumePath} {
		if err := removeProtectedTransactionFile(path); err != nil {
			return err
		}
	}
	return nil
}

func removeProtectedTransactionFile(path string) error {
	if err := validateAdministratorOnlyFile(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (tx *transaction) requireCommittedActivationRetired() error {
	if !tx.committed || tx.journalPath == "" {
		return nil
	}
	expectedRoot := filepath.Join(tx.paths.Transactions, tx.nonce)
	if !strings.EqualFold(filepath.Clean(tx.journalPath), filepath.Join(filepath.Clean(expectedRoot), commitJournalFile)) {
		return errors.New("committed transaction journal is outside its activation workspace")
	}
	workspace := activationWorkspaceForRoot(expectedRoot)
	for _, path := range []string{workspace.tokenPath(), workspace.AuthorizationPath, workspace.ResumePath} {
		if _, err := os.Lstat(path); err == nil {
			return errors.New("committed activation state has not been retired")
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (tx *transaction) revokePreviousIdentity(ctx context.Context, logger *slog.Logger) error {
	currentToken, currentErr := readFixedDeviceToken(tx.paths.DataDir)
	if currentErr != nil {
		return fmt.Errorf("read replacement device token: %w", currentErr)
	}
	sources := append([]identitySource(nil), tx.previousIdentities...)
	for index := range sources {
		if tx.createdDataDir && tx.hadDataDir && strings.EqualFold(filepath.Clean(sources[index].DataDir), filepath.Clean(tx.paths.DataDir)) {
			sources[index].DataDir = tx.backupDataDir
		}
	}
	if tx.preserveIdentity {
		filtered := sources[:0]
		for _, source := range sources {
			preserved, err := tx.isPreservedIdentityPath(source.DataDir)
			if err != nil {
				return err
			}
			if !preserved {
				filtered = append(filtered, source)
			}
		}
		sources = filtered
	}
	expectedDataDirs := append([]string(nil), tx.legacyDataDirs...)
	if tx.createdDataDir && tx.hadDataDir {
		if !tx.quarantineOldState {
			expectedDataDirs = append(expectedDataDirs, tx.backupDataDir)
		}
	} else if tx.hadDataDir && !tx.preserveIdentity {
		expectedDataDirs = append(expectedDataDirs, tx.paths.DataDir)
	}
	if tx.preserveIdentity {
		filtered := expectedDataDirs[:0]
		for _, dataDir := range expectedDataDirs {
			preserved, err := tx.isPreservedIdentityPath(dataDir)
			if err != nil {
				return err
			}
			if !preserved {
				filtered = append(filtered, dataDir)
			}
		}
		expectedDataDirs = filtered
	}
	if err := requireIdentitySourceCoverage(expectedDataDirs, sources); err != nil {
		return err
	}
	revokedCount, err := revokeIdentitySources(ctx, logger, sources, strings.TrimSpace(currentToken), true)
	if err != nil {
		return err
	}
	if revokedCount > 0 {
		logger.Info("previous agent device identities revoked after healthy replacement", slog.Int("count", revokedCount))
	}
	return nil
}

func (tx *transaction) isPreservedIdentityPath(dataDir string) (bool, error) {
	if !tx.preserveIdentity {
		return false, nil
	}
	if !sha256Pattern.MatchString(tx.preservedIdentityHash) {
		return false, errors.New("transaction has no valid preserved identity hash")
	}
	if strings.EqualFold(filepath.Clean(dataDir), filepath.Clean(tx.paths.DataDir)) {
		return true, nil
	}
	token, err := readFixedDeviceToken(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read preserved identity candidate from %s: %w", dataDir, err)
	}
	return constantTimeStringEqual(hashInstallerSecret(token), strings.ToLower(tx.preservedIdentityHash)), nil
}

func requireIdentitySourceCoverage(dataDirs []string, sources []identitySource) error {
	covered := make(map[string]struct{}, len(sources))
	for _, source := range sources {
		covered[strings.ToLower(filepath.Clean(source.DataDir))] = struct{}{}
	}
	for _, dataDir := range dataDirs {
		if _, err := readFixedDeviceToken(dataDir); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("read previous device identity from %s: %w", dataDir, err)
		}
		if _, found := covered[strings.ToLower(filepath.Clean(dataDir))]; !found {
			return fmt.Errorf("device identity in %s has no journaled channel and API provenance", dataDir)
		}
	}
	return nil
}

func discoverLegacyArtifacts(paths Paths) ([]string, []string, error) {
	installCandidates := append([]string{paths.InstallDir}, paths.LegacyInstallDirs...)
	legacyInstallDirs := make([]string, 0, len(paths.LegacyInstallDirs))
	legacyDataDirs := make([]string, 0, len(installCandidates))
	seenData := map[string]struct{}{strings.ToLower(filepath.Clean(paths.DataDir)): {}}
	for _, installDir := range installCandidates {
		info, err := os.Lstat(installDir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !isDirectDirectory(info, installDir) {
			return nil, nil, fmt.Errorf("legacy install directory is unsafe: %s", installDir)
		}
		if !strings.EqualFold(filepath.Clean(installDir), filepath.Clean(paths.InstallDir)) {
			legacyInstallDirs = append(legacyInstallDirs, filepath.Clean(installDir))
		}
		configPath := filepath.Join(installDir, AgentConfigName)
		configInfo, statErr := os.Lstat(configPath)
		if os.IsNotExist(statErr) {
			continue
		}
		if statErr != nil || !isDirectRegularFile(configInfo, configPath) {
			return nil, nil, fmt.Errorf("legacy agent configuration is unsafe: %s", configPath)
		}
		raw, readErr := atomicfile.ReadBounded(configPath, 64<<10)
		if readErr != nil {
			return nil, nil, readErr
		}
		var legacyConfig struct {
			DataDir string `json:"data_dir"`
		}
		if json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}), &legacyConfig) != nil || strings.TrimSpace(legacyConfig.DataDir) == "" {
			continue
		}
		dataDir := filepath.Clean(strings.TrimSpace(legacyConfig.DataDir))
		if _, statErr := os.Lstat(dataDir); os.IsNotExist(statErr) {
			continue
		}
		if !safeLegacyDataDir(paths, dataDir, true) {
			return nil, nil, fmt.Errorf("legacy data directory is outside the safe removal boundary: %s", dataDir)
		}
		if _, tokenErr := readFixedDeviceToken(dataDir); tokenErr != nil {
			continue
		}
		key := strings.ToLower(dataDir)
		if _, duplicate := seenData[key]; !duplicate {
			seenData[key] = struct{}{}
			legacyDataDirs = append(legacyDataDirs, dataDir)
		}
	}
	return legacyInstallDirs, legacyDataDirs, nil
}

func validateLegacyArtifactPaths(paths Paths, installDirs, dataDirs []string) error {
	allowedInstallDirs := make(map[string]struct{}, len(paths.LegacyInstallDirs))
	for _, path := range paths.LegacyInstallDirs {
		allowedInstallDirs[strings.ToLower(filepath.Clean(path))] = struct{}{}
	}
	for _, path := range installDirs {
		if !filepath.IsAbs(path) || strings.ContainsAny(path, "\r\n") || filepath.Clean(path) != path {
			return errors.New("transaction journal contains an unsafe legacy path")
		}
		if _, allowed := allowedInstallDirs[strings.ToLower(path)]; !allowed {
			return errors.New("transaction journal contains an unknown legacy install path")
		}
	}
	for _, path := range dataDirs {
		if filepath.Clean(path) != path || !safeLegacyDataDir(paths, path, false) {
			return errors.New("transaction journal contains an unsafe legacy data path")
		}
	}
	return nil
}

func safeLegacyDataDir(paths Paths, candidate string, requireExisting bool) bool {
	if !filepath.IsAbs(candidate) || strings.ContainsAny(candidate, "\r\n") {
		return false
	}
	cleaned := filepath.Clean(candidate)
	managedRoot := filepath.Join(paths.ProgramDataRoot, "PrinterMS")
	if strings.EqualFold(cleaned, managedRoot) || !pathWithin(managedRoot, cleaned) {
		return false
	}
	info, err := os.Lstat(cleaned)
	if os.IsNotExist(err) {
		return !requireExisting
	}
	if err != nil || !isDirectDirectory(info, cleaned) {
		return false
	}
	lock, err := lockProtectedTreeForRemoval(cleaned)
	if err != nil {
		return false
	}
	lock.close()
	return true
}

func pathWithin(root, candidate string) bool {
	root = strings.TrimSuffix(filepath.Clean(root), string(filepath.Separator))
	candidate = filepath.Clean(candidate)
	return strings.EqualFold(root, candidate) || strings.HasPrefix(strings.ToLower(candidate), strings.ToLower(root+string(filepath.Separator)))
}
