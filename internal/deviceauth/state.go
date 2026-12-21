package deviceauth

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/proto"
)

const (
	deviceAuthorizationCodeBytes = 32
	userAuthorizationCodeBytes   = 5
)

var authorizationCodeEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// ADR-0099
type AuthorizationState struct {
	DeviceCode      string    `json:"device_code"`
	UserCode        string    `json:"user_code"`
	ExpiresAt       time.Time `json:"expires_at"`
	IntervalSeconds int       `json:"interval_seconds"`
	// ADR-0099
	AutoApproved bool `json:"auto_approved,omitempty"`
}

func newPreparedAuthorizationState() (AuthorizationState, error) {
	deviceBytes := make([]byte, deviceAuthorizationCodeBytes)
	if _, err := rand.Read(deviceBytes); err != nil {
		return AuthorizationState{}, fmt.Errorf("generate private device authorization code: %w", err)
	}
	userBytes := make([]byte, userAuthorizationCodeBytes)
	if _, err := rand.Read(userBytes); err != nil {
		return AuthorizationState{}, fmt.Errorf("generate device authorization user code: %w", err)
	}
	rawUserCode := authorizationCodeEncoding.EncodeToString(userBytes)
	return AuthorizationState{
		DeviceCode: "dca_device_" + base64.RawURLEncoding.EncodeToString(deviceBytes),
		UserCode:   rawUserCode[:4] + "-" + rawUserCode[4:],
	}, nil
}

func stateFromResponse(response proto.DeviceAuthorizationResponse) AuthorizationState {
	return AuthorizationState{
		DeviceCode: response.DeviceCode, UserCode: response.UserCode,
		ExpiresAt: response.ExpiresAt, IntervalSeconds: response.IntervalSeconds, AutoApproved: response.AutoApproved,
	}
}

func (state AuthorizationState) response() proto.DeviceAuthorizationResponse {
	return proto.DeviceAuthorizationResponse{
		DeviceCode: state.DeviceCode, UserCode: state.UserCode,
		ExpiresAt: state.ExpiresAt, IntervalSeconds: state.IntervalSeconds, AutoApproved: state.AutoApproved,
	}
}

func (state AuthorizationState) isIssued() bool {
	return !state.ExpiresAt.IsZero() && state.IntervalSeconds > 0
}

func validateAuthorizationState(state AuthorizationState) error {
	if err := validateAuthorizationCodes(state.DeviceCode, state.UserCode); err != nil {
		return err
	}
	if state.ExpiresAt.IsZero() && state.IntervalSeconds == 0 {
		return nil
	}
	if !state.isIssued() {
		return errors.New("invalid authorization lifetime")
	}
	return nil
}

func validateIssuedAuthorization(authorization proto.DeviceAuthorizationResponse) error {
	state := stateFromResponse(authorization)
	if err := validateAuthorizationState(state); err != nil {
		return err
	}
	if !state.isIssued() {
		return errors.New("invalid authorization lifetime")
	}
	return nil
}

func validateAuthorizationCodes(deviceCode, userCode string) error {
	const devicePrefix = "dca_device_"
	encoded := strings.TrimPrefix(deviceCode, devicePrefix)
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if !strings.HasPrefix(deviceCode, devicePrefix) || err != nil || len(decoded) != deviceAuthorizationCodeBytes {
		return errors.New("invalid private device code")
	}
	normalizedUserCode := strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(userCode)), "-", "")
	if len(normalizedUserCode) != 8 {
		return errors.New("invalid approval code")
	}
	for _, character := range normalizedUserCode {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", character) {
			return errors.New("invalid approval code")
		}
	}
	return nil
}
