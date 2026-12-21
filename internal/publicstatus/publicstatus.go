package publicstatus

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

const (
	// ADR-0107
	SchemaVersion = 1
	// ADR-0107
	MaxBytes = 4096

	RoleActive  = config.RoleActive
	RoleStandby = config.RoleStandby

	maxPrinters = 1_000_000

	// ADR-0107
	CheckNowEventName = `Global\PrinterMS-Agent-CheckNow`
)

var (
	versionPattern = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,40})?$`)
	tokenPattern   = regexp.MustCompile(`^[a-z_]{1,40}$`)
)

// ADR-0107
type Status struct {
	SchemaVersion            int        `json:"schema_version"`
	UpdatedAt                time.Time  `json:"updated_at"`
	AgentVersion             string     `json:"agent_version"`
	Role                     string     `json:"role"`
	HeartbeatIntervalSeconds int        `json:"heartbeat_interval_seconds"`
	LastHeartbeatAt          *time.Time `json:"last_heartbeat_at,omitempty"`
	LastAttemptAt            *time.Time `json:"last_attempt_at,omitempty"`
	LastAttemptFailed        bool       `json:"last_attempt_failed"`
	Unauthorized             bool       `json:"unauthorized"`
	Printers                 int        `json:"printers"`
	Discovery                string     `json:"discovery,omitempty"`
	UpdateMode               string     `json:"update_mode,omitempty"`
	Update                   *Update    `json:"update,omitempty"`
	UpdateApproval           bool       `json:"update_approval,omitempty"`
}

type Update struct {
	State         string `json:"state"`
	TargetVersion string `json:"target_version,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

func ValidToken(value string) bool { return tokenPattern.MatchString(value) }

func ValidVersion(value string) bool { return versionPattern.MatchString(value) }

// ADR-0107
func (status Status) Validate() error {
	if status.SchemaVersion < 1 {
		return errors.New("public status schema version is missing")
	}
	if status.UpdatedAt.IsZero() {
		return errors.New("public status time is missing")
	}
	if !versionPattern.MatchString(status.AgentVersion) {
		return errors.New("public status agent version is invalid")
	}
	if status.Role != RoleActive && status.Role != RoleStandby {
		return errors.New("public status role is invalid")
	}
	if status.HeartbeatIntervalSeconds < 0 {
		return errors.New("public status heartbeat interval is negative")
	}
	if status.Printers < 0 || status.Printers > maxPrinters {
		return errors.New("public status printer count is out of range")
	}
	for _, token := range []string{status.Discovery, status.UpdateMode} {
		if token != "" && !tokenPattern.MatchString(token) {
			return errors.New("public status state token is invalid")
		}
	}
	if update := status.Update; update != nil {
		if !tokenPattern.MatchString(update.State) || update.Detail != "" && !tokenPattern.MatchString(update.Detail) {
			return errors.New("public status update state is invalid")
		}
		if update.TargetVersion != "" && !versionPattern.MatchString(update.TargetVersion) {
			return errors.New("public status update version is invalid")
		}
	}
	return nil
}

// ADR-0107
func Encode(status Status) ([]byte, error) {
	if err := status.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBytes {
		return nil, fmt.Errorf("public status exceeds %d bytes", MaxBytes)
	}
	return append(raw, '\n'), nil
}

// ADR-0107
func Decode(raw []byte) (Status, error) {
	var status Status
	if len(raw) > MaxBytes {
		return status, fmt.Errorf("public status exceeds %d bytes", MaxBytes)
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		return Status{}, fmt.Errorf("decode public status: %w", err)
	}
	if err := status.Validate(); err != nil {
		return Status{}, err
	}
	return status, nil
}

// ADR-0107
func Write(path string, raw []byte) error {
	return atomicfile.WriteReadable(path, raw)
}
