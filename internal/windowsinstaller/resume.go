package windowsinstaller

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

const activationResumeSchema = 2

type activationResumeRecord struct {
	Schema      int       `json:"schema"`
	TicketHash  string    `json:"ticket_sha256"`
	Version     string    `json:"setup_version"`
	Channel     string    `json:"release_channel"`
	ServerURL   string    `json:"server_url"`
	AgentSHA256 string    `json:"agent_sha256"`
	CreatedAt   time.Time `json:"created_at"`
}

func newActivationResumeRecord(ticket string, release ReleaseInfo, now time.Time) activationResumeRecord {
	return activationResumeRecord{
		Schema:      activationResumeSchema,
		TicketHash:  hashInstallerSecret(ticket),
		Version:     strings.TrimSpace(release.Version),
		Channel:     strings.ToLower(strings.TrimSpace(release.Channel)),
		ServerURL:   strings.TrimSpace(release.ServerURL),
		AgentSHA256: strings.ToLower(strings.TrimSpace(release.AgentSHA256)),
		CreatedAt:   now.UTC(),
	}
}

func (record activationResumeRecord) matches(ticket string, release ReleaseInfo) bool {
	if record.Schema != activationResumeSchema || record.CreatedAt.IsZero() {
		return false
	}
	provenance := record.identityProvenance()
	if err := provenance.validate(); err != nil || !provenance.matches(release.identityProvenance()) {
		return false
	}
	expectedTicketHash := hashInstallerSecret(ticket)
	return constantTimeStringEqual(strings.ToLower(record.TicketHash), expectedTicketHash) &&
		strings.TrimSpace(record.Version) == strings.TrimSpace(release.Version) &&
		constantTimeStringEqual(strings.ToLower(record.AgentSHA256), strings.ToLower(strings.TrimSpace(release.AgentSHA256)))
}

func (record activationResumeRecord) identityProvenance() identityProvenance {
	return identityProvenance{Channel: record.Channel, ServerURL: record.ServerURL}
}

func hashInstallerSecret(value string) string {
	digest := sha256.Sum256([]byte(strings.TrimSpace(value)))
	return hex.EncodeToString(digest[:])
}

func constantTimeStringEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func parseDeviceTokenMarker(raw []byte) (string, error) {
	token, err := config.ParseTokenFile(raw)
	if err != nil {
		return "", err
	}
	if err := validateDeviceToken(token); err != nil {
		return "", err
	}
	return token, nil
}

func validateDeviceToken(token string) error {
	const prefix = "dca_live_"
	trimmed := strings.TrimSpace(token)
	if !strings.HasPrefix(trimmed, prefix) {
		return errors.New("invalid device token prefix")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(trimmed, prefix))
	if err != nil || len(decoded) != 32 {
		return errors.New("invalid device token format")
	}
	return nil
}
