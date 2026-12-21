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
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/client"
)

type persistedIdentityConfig struct {
	ServerURL      string `json:"server_url"`
	ReleaseChannel string `json:"release_channel"`
	DataDir        string `json:"data_dir"`
}

type identitySource struct {
	DataDir       string `json:"data_dir"`
	WorkspaceRoot string `json:"workspace_root,omitempty"`
	Channel       string `json:"release_channel"`
	ServerURL     string `json:"server_url"`
}

type deviceIdentity struct {
	token      string
	provenance identityProvenance
	tokenPaths []string
}

func newIdentitySource(dataDir, workspaceRoot string, provenance identityProvenance) identitySource {
	return identitySource{
		DataDir:       dataDir,
		WorkspaceRoot: workspaceRoot,
		Channel:       provenance.Channel,
		ServerURL:     provenance.ServerURL,
	}
}

func (source identitySource) identityProvenance() identityProvenance {
	return identityProvenance{Channel: source.Channel, ServerURL: source.ServerURL}
}

// ADR-0124
func installedIdentitySources(paths Paths, legacyDataDirs []string) ([]identitySource, error) {
	sources, unresolvedDataDirs, err := installedIdentityInventory(paths, legacyDataDirs)
	if err != nil {
		return nil, err
	}
	if len(unresolvedDataDirs) > 0 {
		return nil, fmt.Errorf("device identity in %s has no valid channel and API provenance", unresolvedDataDirs[0])
	}
	return sources, nil
}

// ADR-0124
func installedIdentityInventory(paths Paths, legacyDataDirs []string) ([]identitySource, []string, error) {
	targets := append([]string{paths.DataDir}, legacyDataDirs...)
	targetsWithTokens := make(map[string]struct{}, len(targets))
	for _, dataDir := range targets {
		_, err := readFixedDeviceToken(dataDir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			markerPresent, markerErr := hasDirectRegularTokenMarker(dataDir)
			if markerErr != nil || !markerPresent {
				return nil, nil, fmt.Errorf("read installed device identity from %s: %w", dataDir, err)
			}
		}
		targetsWithTokens[strings.ToLower(filepath.Clean(dataDir))] = struct{}{}
	}
	if len(targetsWithTokens) == 0 {
		return nil, nil, nil
	}

	configPaths := []string{paths.ConfigPath}
	for _, installDir := range paths.LegacyInstallDirs {
		configPaths = append(configPaths, filepath.Join(installDir, AgentConfigName))
	}
	sourcesByDataDir := make(map[string]identitySource, len(targetsWithTokens))
	invalidSourceKeys := make(map[string]struct{}, len(targetsWithTokens))
	fixedDataKey := strings.ToLower(filepath.Clean(paths.DataDir))
	for _, configPath := range configPaths {
		configuration, err := readPersistedIdentityConfig(configPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			if strings.EqualFold(filepath.Clean(configPath), filepath.Clean(paths.ConfigPath)) {
				if _, hasFixedToken := targetsWithTokens[fixedDataKey]; hasFixedToken {
					invalidSourceKeys[fixedDataKey] = struct{}{}
				}
			}
			continue
		}
		dataDir := filepath.Clean(strings.TrimSpace(configuration.DataDir))
		key := strings.ToLower(dataDir)
		if _, hasToken := targetsWithTokens[key]; !hasToken {
			continue
		}
		if key == fixedDataKey && !strings.EqualFold(filepath.Clean(configPath), filepath.Clean(paths.ConfigPath)) {
			continue
		}
		provenance, err := identityProvenanceFromConfig(configuration.ReleaseChannel, configuration.ServerURL)
		if err != nil {
			invalidSourceKeys[key] = struct{}{}
			delete(sourcesByDataDir, key)
			continue
		}
		source := newIdentitySource(dataDir, "", provenance)
		if existing, duplicate := sourcesByDataDir[key]; duplicate && !existing.identityProvenance().matches(provenance) {
			invalidSourceKeys[key] = struct{}{}
			delete(sourcesByDataDir, key)
			continue
		}
		if _, invalid := invalidSourceKeys[key]; invalid {
			continue
		}
		sourcesByDataDir[key] = source
	}

	sources := make([]identitySource, 0, len(targetsWithTokens))
	unresolvedDataDirs := make([]string, 0, len(targetsWithTokens))
	for _, dataDir := range targets {
		key := strings.ToLower(filepath.Clean(dataDir))
		if _, hasToken := targetsWithTokens[key]; !hasToken {
			continue
		}
		source, found := sourcesByDataDir[key]
		if !found {
			unresolvedDataDirs = append(unresolvedDataDirs, filepath.Clean(dataDir))
			continue
		}
		sources = append(sources, source)
	}
	return sources, unresolvedDataDirs, nil
}

func hasDirectRegularTokenMarker(dataDir string) (bool, error) {
	path := filepath.Join(dataDir, deviceTokenFile)
	file, err := openDeviceTokenMarkerNoFollow(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_ = file.Close()
	return true, nil
}

func readPersistedIdentityConfig(path string) (persistedIdentityConfig, error) {
	if err := requireSafeRegularInstalledFile(path, "device identity configuration"); err != nil {
		return persistedIdentityConfig{}, err
	}
	raw, err := atomicfile.ReadBounded(path, maximumInstalledConfigBytes)
	if err != nil {
		return persistedIdentityConfig{}, err
	}
	var configuration persistedIdentityConfig
	if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}), &configuration); err != nil {
		return persistedIdentityConfig{}, err
	}
	if strings.TrimSpace(configuration.DataDir) == "" {
		return persistedIdentityConfig{}, errors.New("device identity configuration has no state directory")
	}
	return configuration, nil
}

func activationIdentitySources(paths Paths) ([]identitySource, error) {
	candidates, err := scanInstallerTransactionRoots(paths.Transactions)
	if err != nil {
		return nil, err
	}
	sources := make([]identitySource, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.HasJournal {
			return nil, errors.New("pending installer transaction must be recovered before its activation identity is inspected")
		}
		workspace, err := inspectActivationWorkspace(candidate.Root)
		if err != nil {
			return nil, err
		}
		if workspace == nil {
			continue
		}
		sources = append(sources, *workspace)
	}
	return sources, nil
}

func inspectActivationWorkspace(root string) (*identitySource, error) {
	if err := validateActivationWorkspaceDirectories(root); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	stateDir := filepath.Join(root, "activation", "state")
	if _, err := readFixedDeviceToken(stateDir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("read activation workspace identity: %w", err)
	}
	record, err := loadActivationResumeRecord(root)
	if err != nil {
		return nil, fmt.Errorf("activation workspace with an approved identity has invalid provenance: %w", err)
	}
	provenance := record.identityProvenance()
	if err := provenance.validate(); err != nil {
		return nil, fmt.Errorf("validate activation workspace identity provenance: %w", err)
	}
	source := newIdentitySource(stateDir, root, provenance)
	return &source, nil
}

func loadDeviceIdentities(sources []identitySource, currentToken string) ([]deviceIdentity, error) {
	identitiesByToken := make(map[string]*deviceIdentity, len(sources))
	orderedHashes := make([]string, 0, len(sources))
	for _, source := range sources {
		provenance := source.identityProvenance()
		if err := provenance.validate(); err != nil {
			return nil, fmt.Errorf("validate identity provenance for %s: %w", source.DataDir, err)
		}
		token, err := readFixedDeviceToken(source.DataDir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read local device identity for revocation: %w", err)
		}
		if constantTimeStringEqual(strings.TrimSpace(token), strings.TrimSpace(currentToken)) {
			continue
		}
		tokenHash := hashInstallerSecret(token)
		if existing, duplicate := identitiesByToken[tokenHash]; duplicate {
			if !existing.provenance.matches(provenance) {
				return nil, errors.New("the same device token has conflicting revocation provenance")
			}
			existing.tokenPaths = append(existing.tokenPaths, filepath.Join(source.DataDir, deviceTokenFile))
			continue
		}
		identitiesByToken[tokenHash] = &deviceIdentity{
			token:      token,
			provenance: provenance,
			tokenPaths: []string{filepath.Join(source.DataDir, deviceTokenFile)},
		}
		orderedHashes = append(orderedHashes, tokenHash)
	}
	identities := make([]deviceIdentity, 0, len(orderedHashes))
	for _, tokenHash := range orderedHashes {
		identities = append(identities, *identitiesByToken[tokenHash])
	}
	return identities, nil
}

func revokeIdentitySources(ctx context.Context, logger *slog.Logger, sources []identitySource, currentToken string, removeTokenMarkers bool) (int, error) {
	identities, err := loadDeviceIdentities(sources, currentToken)
	if err != nil {
		return 0, err
	}
	for _, identity := range identities {
		revokeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		revokeErr := client.New(identity.provenance.ServerURL, "setup-identity-recovery", setupClientOptions(client.WithToken(identity.token))...).Revoke(revokeCtx)
		cancel()
		if revokeErr != nil && !errors.Is(revokeErr, client.ErrUnauthorized) {
			logger.Error("server-side token revocation was not confirmed; local identity is preserved",
				slog.String("channel", identity.provenance.Channel),
				slog.String("error", RedactSecrets(revokeErr.Error())),
			)
			return 0, fmt.Errorf("server-side device identity revocation was not confirmed: %w", revokeErr)
		}
		if !removeTokenMarkers {
			continue
		}
		for _, tokenPath := range identity.tokenPaths {
			if err := os.Remove(tokenPath); err != nil && !os.IsNotExist(err) {
				return 0, fmt.Errorf("remove revoked previous token marker: %w", err)
			}
		}
	}
	return len(identities), nil
}
