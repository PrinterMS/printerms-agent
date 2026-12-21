package proto

import (
	"errors"
	"regexp"
	"time"
)

const ShadowProtocol = 1

const HybridEnvelopeProtocol = 2

var (
	shadowDefinitionIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,80}$`)
	shadowBundleVersion       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,80}$`)
)

type ShadowCounterReading struct {
	Device        DeviceRef `json:"device"`
	CapturedAt    time.Time `json:"captured_at"`
	DefinitionID  string    `json:"definition_id"`
	BundleVersion string    `json:"bundle_version"`
	Total         *int64    `json:"total,omitempty"`
	Mono          *int64    `json:"mono,omitempty"`
	Color         *int64    `json:"color,omitempty"`
	HasSplit      bool      `json:"has_split,omitempty"`
	TotalIsMono   bool      `json:"total_is_mono,omitempty"`
}

func (r *ShadowCounterReading) validate() error {
	if !shadowDefinitionIDPattern.MatchString(r.DefinitionID) {
		return errors.New("definition_id is invalid")
	}
	if !shadowBundleVersion.MatchString(r.BundleVersion) {
		return errors.New("bundle_version is invalid")
	}
	if r.Total == nil && r.Mono == nil && r.Color == nil {
		return errors.New("carries no counter")
	}
	for _, value := range []*int64{r.Total, r.Mono, r.Color} {
		if value != nil && *value < 0 {
			return errors.New("counter cannot be negative")
		}
	}
	return nil
}
