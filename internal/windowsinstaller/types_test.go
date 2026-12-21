package windowsinstaller

import (
	"fmt"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
)

func TestReleaseInfoValidateProductionTrust(t *testing.T) {
	valid := ReleaseInfo{
		Version:           "v1.4.0",
		Channel:           ReleaseChannelProduction,
		ServerURL:         "https://api.printerms.com",
		AgentSHA256:       strings.Repeat("ab", 32),
		SignerIdentityEKU: "1.3.6.1.4.1.311.97.427192588.628012987.912470914.891039326",
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid production release rejected: %v", err)
	}

	cases := []ReleaseInfo{
		{Version: valid.Version, Channel: valid.Channel, ServerURL: "http://api.printerms.com", AgentSHA256: valid.AgentSHA256, SignerIdentityEKU: valid.SignerIdentityEKU},
		{Version: valid.Version, Channel: valid.Channel, ServerURL: "https://api.printerms.com:444", AgentSHA256: valid.AgentSHA256, SignerIdentityEKU: valid.SignerIdentityEKU},
		{Version: valid.Version, Channel: valid.Channel, ServerURL: "https://attacker.invalid", AgentSHA256: valid.AgentSHA256, SignerIdentityEKU: valid.SignerIdentityEKU},
		{Version: valid.Version, Channel: "", ServerURL: valid.ServerURL, AgentSHA256: valid.AgentSHA256, SignerIdentityEKU: valid.SignerIdentityEKU},
		{Version: valid.Version, Channel: valid.Channel, ServerURL: valid.ServerURL, AgentSHA256: "", SignerIdentityEKU: valid.SignerIdentityEKU},
		{Version: valid.Version, Channel: valid.Channel, ServerURL: valid.ServerURL, AgentSHA256: valid.AgentSHA256, SignerIdentityEKU: "1.3.6.1.5.5.7.3.3"},
	}
	for index, candidate := range cases {
		if err := candidate.Validate(); err == nil {
			t.Fatalf("invalid release case %d was accepted", index)
		}
	}
}

func TestReleaseInfoValidateStagingTrust(t *testing.T) {
	release := ReleaseInfo{
		Version:           "v1.4.0",
		Channel:           ReleaseChannelStaging,
		ServerURL:         "https://api-staging.printerms.com",
		AgentSHA256:       strings.Repeat("ab", 32),
		SignerIdentityEKU: "1.3.6.1.4.1.311.97.427192588.628012987.912470914.891039326",
	}
	if err := release.Validate(); err != nil {
		t.Fatalf("valid staging release rejected: %v", err)
	}
	release.ServerURL = "https://api.printerms.com"
	if err := release.Validate(); err == nil {
		t.Fatal("staging release accepted the production API")
	}
}

func TestReleaseInfoAllowsExplicitLoopbackDevelopment(t *testing.T) {
	release := ReleaseInfo{
		Version:           "0.0.0-dev",
		Channel:           ReleaseChannelDevelopment,
		ServerURL:         "http://127.0.0.1:8080",
		AgentSHA256:       strings.Repeat("1", 64),
		SignerIdentityEKU: "1.3.6.1.4.1.311.97.1",
		Development:       true,
	}
	if err := release.Validate(); err != nil {
		t.Fatalf("explicit development loopback rejected: %v", err)
	}
	release.Development = false
	if err := release.Validate(); err == nil {
		t.Fatal("production release accepted a loopback API")
	}
}

func TestDescribeActivationTarget(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "hu")
	for _, testCase := range []struct {
		approval deviceauth.Approval
		want     string
	}{
		{deviceauth.Approval{OrganizationName: "Kft", NetworkName: "Iroda", NodeName: "Recepció"}, "Kft / Iroda (Recepció)"},
		{deviceauth.Approval{OrganizationName: " Kft ", NetworkName: ""}, "Kft"},
		{deviceauth.Approval{NodeName: "Recepció"}, ""},
		{deviceauth.Approval{}, ""},
	} {
		if got := describeActivationTarget(testCase.approval); got != testCase.want {
			t.Fatalf("describeActivationTarget(%+v)=%q want %q", testCase.approval, got, testCase.want)
		}
	}
	if !strings.Contains(activationWaitingDetail(), "Hálózatok > Új ügynök") {
		t.Fatal("waiting detail must tell where to enter the code")
	}
}

func TestRedactSecrets(t *testing.T) {
	input := "ticket=dca_install_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG token=dca_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	redacted := RedactSecrets(input)
	if strings.Contains(redacted, "abcdefghijklmnopqrstuvwxyz") || strings.Contains(redacted, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		t.Fatalf("secret remained in redacted output: %q", redacted)
	}
	if !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("redaction marker missing: %q", redacted)
	}
}

func TestDiagnosticErrorIncludesCauseWithoutChangingPublicSetupError(t *testing.T) {
	secret := "dca_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	err := setupError("PMS-T001", "safe message", fmt.Errorf("low-level failure token=%s", secret))
	if strings.Contains(err.Error(), "low-level") {
		t.Fatal("public setup error exposed its underlying cause")
	}
	diagnostic := RedactSecrets(diagnosticErrorString(err))
	if !strings.Contains(diagnostic, "low-level failure") || strings.Contains(diagnostic, secret) {
		t.Fatalf("unexpected diagnostic: %q", diagnostic)
	}
}

func TestVerifyPayload(t *testing.T) {
	payload := append([]byte("MZ"), []byte("signed fixture")...)
	const digest = "d7b559f84431d3e7fad924e9ccd456db56272608d24ff840ef4c330401672f75"
	if err := VerifyPayload(payload, digest); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	if err := VerifyPayload(payload, strings.Repeat("0", 64)); err == nil {
		t.Fatal("payload with wrong digest accepted")
	}
}
