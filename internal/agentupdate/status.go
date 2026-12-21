package agentupdate

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const statusSchemaVersion = 1

const (
	StateManifestVerified = "manifest_verified"
	StateUpdateRequired   = "update_required"
	StateCandidateStaged  = "candidate_staged"
	StateInstalling       = "installing"
	StateProbation        = "probation"
	StateSucceeded        = "succeeded"
	StateFailed           = "failed"
	StateRolledBack       = "rolled_back"
	StateBlockedByPolicy  = "blocked_by_policy"
)

// ADR-0095
const StateSoakWaiting = "soak_waiting"

// ADR-0095
const DetailApprovalRequired = "approval_required"

const (
	FailureManifestFetch     = "manifest_fetch"
	FailureManifestVerify    = "manifest_verify"
	FailureVersionInvalid    = "version_invalid"
	FailureArtifactDownload  = "artifact_download"
	FailureArtifactIntegrity = "artifact_integrity"
	FailureInstall           = "install"
	FailureProbation         = "probation"
	FailureRollback          = "rollback"
)

var validStates = map[string]struct{}{
	StateManifestVerified: {}, StateUpdateRequired: {}, StateCandidateStaged: {},
	StateInstalling: {}, StateProbation: {}, StateSucceeded: {}, StateFailed: {}, StateRolledBack: {},
	StateBlockedByPolicy: {},
}

var validFailureCodes = map[string]struct{}{
	FailureManifestFetch: {}, FailureManifestVerify: {}, FailureVersionInvalid: {},
	FailureArtifactDownload: {}, FailureArtifactIntegrity: {}, FailureInstall: {},
	FailureProbation: {}, FailureRollback: {},
}

// ADR-0095
type Status struct {
	SchemaVersion    int        `json:"schema_version"`
	State            string     `json:"state"`
	TargetVersion    string     `json:"target_version"`
	ManifestSequence uint64     `json:"manifest_sequence"`
	FailureCode      string     `json:"failure_code,omitempty"`
	FailureDetail    string     `json:"failure_detail,omitempty"`
	UpdatedAt        string     `json:"updated_at"`
	NotBefore        *time.Time `json:"-"`
}

func (status Status) Equal(other Status) bool {
	sameNotBefore := status.NotBefore == nil && other.NotBefore == nil ||
		status.NotBefore != nil && other.NotBefore != nil && status.NotBefore.Equal(*other.NotBefore)
	status.NotBefore, other.NotBefore = nil, nil
	return sameNotBefore && status == other
}

type StatusStore struct {
	path string
	now  func() time.Time

	mu        sync.RWMutex
	loaded    bool
	current   *Status
	transient *Status
}

func NewStatusStore(path string, now func() time.Time) *StatusStore {
	if now == nil {
		now = time.Now
	}
	return &StatusStore{path: path, now: now}
}

func (store *StatusStore) Load() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.loaded = true
	raw, err := os.ReadFile(store.path) //nolint:gosec // fixed private agent state path
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read update status: %w", err)
	}
	var status Status
	if err := strictjson.Decode(raw, &status, 4096, 6); err != nil {
		return fmt.Errorf("decode update status: %w", err)
	}
	if err := validateStatus(status); err != nil {
		return err
	}
	store.current = &status
	return nil
}

func (store *StatusStore) Set(state, targetVersion string, manifestSequence uint64, failureCode string) error {
	return store.SetDetailed(state, targetVersion, manifestSequence, failureCode, "")
}

func (store *StatusStore) SetDetailed(state, targetVersion string, manifestSequence uint64, failureCode, failureDetail string) error {
	status := Status{
		SchemaVersion: statusSchemaVersion, State: state, TargetVersion: targetVersion,
		ManifestSequence: manifestSequence, FailureCode: failureCode, FailureDetail: failureDetail,
		UpdatedAt: store.now().UTC().Format(time.RFC3339),
	}
	if err := validateStatus(status); err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if !store.loaded {
		return errors.New("update status store must be loaded before use")
	}
	if store.current != nil {
		replay := status
		replay.UpdatedAt = store.current.UpdatedAt
		if store.current.Equal(replay) {
			store.transient = nil
			return nil
		}
	}
	if err := atomicWriteJSON(store.path, status); err != nil {
		return fmt.Errorf("persist update status: %w", err)
	}
	store.current = &status
	store.transient = nil
	return nil
}

// ADR-0095
func (store *StatusStore) SetTransient(state, targetVersion string, manifestSequence uint64, detail string, notBefore *time.Time) error {
	switch {
	case state == StateSoakWaiting && detail == "":
	case state == StateBlockedByPolicy && detail == DetailApprovalRequired && notBefore == nil:
	default:
		return fmt.Errorf("update status state %q with detail %q is not a transient state", state, detail)
	}
	if !isCanonicalVersion(targetVersion) {
		return errors.New("update status target_version is invalid")
	}
	if manifestSequence == 0 {
		return errors.New("update status manifest_sequence must be positive")
	}
	status := Status{
		SchemaVersion: statusSchemaVersion, State: state, TargetVersion: targetVersion,
		ManifestSequence: manifestSequence, FailureDetail: detail, UpdatedAt: store.now().UTC().Format(time.RFC3339),
	}
	if notBefore != nil {
		deadline := notBefore.UTC()
		status.NotBefore = &deadline
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.transient != nil {
		replay := status
		replay.UpdatedAt = store.transient.UpdatedAt
		if store.transient.Equal(replay) {
			return nil
		}
	}
	store.transient = &status
	return nil
}

func (store *StatusStore) Current() *Status {
	if store == nil {
		return nil
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	source := store.current
	if store.transient != nil {
		source = store.transient
	}
	if source == nil {
		return nil
	}
	status := *source
	if source.NotBefore != nil {
		deadline := *source.NotBefore
		status.NotBefore = &deadline
	}
	return &status
}

func validateStatus(status Status) error {
	if status.SchemaVersion != statusSchemaVersion {
		return fmt.Errorf("update status schema_version = %d, want %d", status.SchemaVersion, statusSchemaVersion)
	}
	if _, exists := validStates[status.State]; !exists {
		return fmt.Errorf("update status state %q is invalid", status.State)
	}
	if !isCanonicalVersion(status.TargetVersion) {
		return errors.New("update status target_version is invalid")
	}
	if status.ManifestSequence == 0 {
		return errors.New("update status manifest_sequence must be positive")
	}
	if status.State == StateFailed {
		if _, exists := validFailureCodes[status.FailureCode]; !exists {
			return errors.New("failed update status requires an allowlisted failure_code")
		}
	} else if status.FailureCode != "" {
		return errors.New("only failed update status may carry failure_code")
	}
	if status.FailureDetail != "" && (status.FailureCode == "" || !ValidFailureDetail(status.FailureDetail)) {
		return errors.New("update status failure_detail must be allowlisted and accompany a failure_code")
	}
	updatedAt, err := time.Parse(time.RFC3339, status.UpdatedAt)
	if err != nil || status.UpdatedAt != updatedAt.UTC().Format(time.RFC3339) {
		return errors.New("update status updated_at must be canonical UTC RFC3339")
	}
	return nil
}
