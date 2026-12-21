package deviceauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
)

const (
	StatusWaiting  = "waiting"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusDormant  = "dormant"
)

const maxStatusBytes = 4096

type Status struct {
	State            string    `json:"state"`
	UserCode         string    `json:"user_code,omitempty"`
	ExpiresAt        time.Time `json:"expires_at,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
	OrganizationName string    `json:"organization_name,omitempty"`
	NetworkName      string    `json:"network_name,omitempty"`
	NodeName         string    `json:"node_name,omitempty"`
}

func WriteStatus(path string, status Status) error {
	if status.UpdatedAt.IsZero() {
		status.UpdatedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	if err := atomicfile.WritePrivate(path, raw); err != nil {
		return fmt.Errorf("write activation status: %w", err)
	}
	return nil
}

func ReadStatus(path string) (Status, error) {
	raw, err := atomicfile.ReadBounded(path, maxStatusBytes)
	if err != nil {
		return Status{}, err
	}
	var status Status
	if err := json.Unmarshal(raw, &status); err != nil {
		return Status{}, fmt.Errorf("parse activation status: %w", err)
	}
	return status, nil
}

func (s Status) HasCurrentCode(now time.Time) bool {
	return s.State == StatusWaiting && s.UserCode != "" && s.ExpiresAt.After(now)
}

func RequestResume(path string) error {
	if err := atomicfile.WritePrivate(path, []byte("resume")); err != nil {
		return fmt.Errorf("request activation resume: %w", err)
	}
	return nil
}

func TakeResumeRequest(path string) bool {
	return os.Remove(path) == nil
}

type FileStore struct{ Path string }

func (s FileStore) Load() (AuthorizationState, error) {
	raw, err := atomicfile.ReadBounded(s.Path, maxStatusBytes)
	if err != nil {
		return AuthorizationState{}, err
	}
	var state AuthorizationState
	if err := json.Unmarshal(raw, &state); err != nil {
		return AuthorizationState{}, fmt.Errorf("parse preserved authorization: %w", err)
	}
	return state, nil
}

func (s FileStore) Save(state AuthorizationState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return atomicfile.WritePrivate(s.Path, raw)
}

func (s FileStore) Clear() error {
	if err := os.Remove(s.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
