package selfupdate

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	probationFileName = "agent-update-probation.json"
	healthyFileName   = "agent-update-healthy.json"
	rollbackFileName  = "agent-update-rollback.json"
	protocolMaxBytes  = 4096
)

type Plan struct {
	BinaryPath               string
	ConfigPath               string
	DataDir                  string
	TrustRootBase64          string
	CurrentVersion           string
	WindowsArtifactTrustMode string
	WindowsSignerIdentityEKU string
	DarwinDeveloperTeamID    string
}

type Staged struct {
	commit func() error
	once   sync.Once
	err    error
}

func (staged *Staged) Commit() error {
	staged.once.Do(func() {
		if staged.commit != nil {
			staged.err = staged.commit()
		}
	})
	return staged.err
}

func Stage(plan Plan) (*Staged, error) {
	validated, err := validatePlan(plan)
	if err != nil {
		return nil, err
	}
	commit, err := stagePlatform(validated)
	if err != nil {
		return nil, err
	}
	return &Staged{commit: commit}, nil
}

func Ready(plan Plan) bool {
	if !Supported() {
		return false
	}
	_, err := validatePlan(plan)
	return err == nil
}

func validatePlan(plan Plan) (Plan, error) {
	var err error
	plan.BinaryPath, err = validatePath("binary", plan.BinaryPath)
	if err != nil {
		return Plan{}, err
	}
	if strings.TrimSpace(plan.ConfigPath) != "" {
		plan.ConfigPath, err = validatePath("configuration", plan.ConfigPath)
		if err != nil {
			return Plan{}, err
		}
	}
	plan.DataDir, err = validatePath("data directory", plan.DataDir)
	if err != nil {
		return Plan{}, err
	}
	if strings.TrimSpace(plan.TrustRootBase64) == "" {
		return Plan{}, errors.New("agent update trust root is empty")
	}
	plan.TrustRootBase64 = strings.TrimSpace(plan.TrustRootBase64)
	plan.CurrentVersion = strings.TrimSpace(plan.CurrentVersion)
	if plan.CurrentVersion == "" || strings.ContainsAny(plan.CurrentVersion, "\r\n") {
		return Plan{}, errors.New("current agent version is invalid")
	}
	plan.WindowsSignerIdentityEKU = strings.TrimSpace(plan.WindowsSignerIdentityEKU)
	plan.WindowsArtifactTrustMode = strings.ToLower(strings.TrimSpace(plan.WindowsArtifactTrustMode))
	plan.DarwinDeveloperTeamID = strings.TrimSpace(plan.DarwinDeveloperTeamID)
	return plan, nil
}

func validatePath(label, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n") || !filepath.IsAbs(value) {
		return "", fmt.Errorf("%s path must be a non-empty absolute path", label)
	}
	cleaned := filepath.Clean(value)
	root := filepath.VolumeName(cleaned) + string(filepath.Separator)
	for _, protected := range []string{root, "/etc", "/usr", "/var", "/opt", "/home", "/Users", "/root", "/tmp"} {
		if protected != "" && strings.EqualFold(cleaned, filepath.Clean(protected)) {
			return "", fmt.Errorf("refusing protected %s path %q", label, cleaned)
		}
	}
	return cleaned, nil
}

type probationRecord struct {
	SchemaVersion    int    `json:"schema_version"`
	Nonce            string `json:"nonce"`
	TargetVersion    string `json:"target_version"`
	ManifestSequence uint64 `json:"manifest_sequence"`
}

type healthRecord struct {
	SchemaVersion int    `json:"schema_version"`
	Nonce         string `json:"nonce"`
	Version       string `json:"version"`
}

type rollbackRecord struct {
	SchemaVersion    int    `json:"schema_version"`
	TargetVersion    string `json:"target_version"`
	ManifestSequence uint64 `json:"manifest_sequence"`
}

func MarkHealthy(dataDir, runningVersion string) (bool, error) {
	probationPath := filepath.Join(dataDir, probationFileName)
	raw, err := os.ReadFile(probationPath) //nolint:gosec // fixed private agent state path
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read update probation: %w", err)
	}
	var probation probationRecord
	if err := strictjson.Decode(raw, &probation, protocolMaxBytes, 6); err != nil {
		return false, fmt.Errorf("decode update probation: %w", err)
	}
	if probation.SchemaVersion != 1 || !validNonce(probation.Nonce) || probation.TargetVersion != runningVersion || probation.ManifestSequence == 0 {
		return false, errors.New("update probation does not match the running binary")
	}
	health := fmt.Sprintf(`{"schema_version":1,"nonce":%q,"version":%q}`, probation.Nonce, runningVersion)
	healthyPath := filepath.Join(dataDir, healthyFileName)
	file, err := os.OpenFile(healthyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		existing, readErr := os.ReadFile(healthyPath) //nolint:gosec // fixed private state path
		if readErr != nil {
			return false, readErr
		}
		var record healthRecord
		if decodeErr := strictjson.Decode(existing, &record, protocolMaxBytes, 4); decodeErr != nil {
			return false, fmt.Errorf("decode existing update health acknowledgement: %w", decodeErr)
		}
		if record.SchemaVersion != 1 || record.Nonce != probation.Nonce || record.Version != runningVersion {
			return false, errors.New("existing update health acknowledgement does not match probation")
		}
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("create update health acknowledgement: %w", err)
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(healthyPath)
		}
	}()
	if _, err := file.WriteString(health); err != nil {
		return false, err
	}
	if err := file.Sync(); err != nil {
		return false, err
	}
	if err := file.Close(); err != nil {
		return false, err
	}
	complete = true
	return true, nil
}

// ADR-0103
func PendingTransaction(dataDir string) bool {
	if strings.TrimSpace(dataDir) == "" {
		return true
	}
	return stateFileMayExist(filepath.Join(dataDir, probationFileName)) || platformTransactionPending(dataDir)
}

func stateFileMayExist(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
}

func RollbackBlocks(dataDir, targetVersion string, sequence uint64) (bool, error) {
	raw, err := os.ReadFile(filepath.Join(dataDir, rollbackFileName)) //nolint:gosec // fixed private state path
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var rollback rollbackRecord
	if err := strictjson.Decode(raw, &rollback, protocolMaxBytes, 6); err != nil {
		return false, err
	}
	if rollback.SchemaVersion != 1 || rollback.TargetVersion == "" || rollback.ManifestSequence == 0 {
		return false, errors.New("update rollback record is invalid")
	}
	return rollback.TargetVersion == targetVersion && rollback.ManifestSequence == sequence, nil
}

func randomNonce() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func validNonce(value string) bool { return isLowerHex(value, 32) }

func isLowerHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}

func sha256File(path string) (string, error) {
	file, err := os.Open(path) //nolint:gosec // fixed protected update path
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	read, err := io.Copy(hash, io.LimitReader(file, agentupdate.MaxArtifactBytes+1))
	if err != nil || read == 0 || read > agentupdate.MaxArtifactBytes {
		return "", errors.New("binary is unreadable, empty, or oversized")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func writeExclusiveMarker(path string, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	return file.Close()
}
