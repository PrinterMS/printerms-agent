package updateapproval

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

const (
	FileName      = "update-approval-request.json"
	SchemaVersion = 1
	// ADR-0092
	MaxAge = 24 * time.Hour
	// ADR-0092
	MaxBytes = 1024
)

var versionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,40})?$`)

func ValidVersion(version string) bool { return versionPattern.MatchString(version) }

type Request struct {
	SchemaVersion int       `json:"schema_version"`
	TargetVersion string    `json:"target_version"`
	RequestedAt   time.Time `json:"requested_at"`
}

func New(version string, now time.Time) (Request, error) {
	request := Request{SchemaVersion: SchemaVersion, TargetVersion: version, RequestedAt: now.UTC()}
	if err := request.Validate(now); err != nil {
		return Request{}, err
	}
	return request, nil
}

var ErrExpired = errors.New("update approval request expired")

// ADR-0092
func (r Request) Validate(now time.Time) error {
	if r.SchemaVersion < 1 {
		return fmt.Errorf("update approval schema version %d is invalid", r.SchemaVersion)
	}
	if !ValidVersion(r.TargetVersion) {
		return fmt.Errorf("update approval target version is invalid")
	}
	if r.RequestedAt.IsZero() {
		return fmt.Errorf("update approval time is missing")
	}
	if age := now.Sub(r.RequestedAt); age > MaxAge || age < -time.Minute {
		return ErrExpired
	}
	return nil
}

func (r Request) Encode() ([]byte, error) {
	return json.Marshal(r)
}

// ADR-0092
func Decode(data []byte, now time.Time) (Request, error) {
	if len(data) > MaxBytes {
		return Request{}, fmt.Errorf("update approval request exceeds %d bytes", MaxBytes)
	}
	var request Request
	if err := json.Unmarshal(data, &request); err != nil {
		return Request{}, fmt.Errorf("decode update approval request: %w", err)
	}
	return request, request.Validate(now)
}
