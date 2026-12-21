package windowsinstaller

import (
	"encoding/base64"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestActivationResumeRecordMatchesOnlySameTicketAndRelease(t *testing.T) {
	ticket := "dca_install_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	release := ReleaseInfo{
		Version:           "v1.4.0",
		Channel:           ReleaseChannelProduction,
		ServerURL:         "https://api.printerms.com",
		AgentSHA256:       strings.Repeat("ab", 32),
		SignerIdentityEKU: "1.3.6.1.4.1.311.97.427192588.628012987.912470914.891039326",
	}
	record := newActivationResumeRecord(ticket, release, time.Now())

	if !record.matches(ticket, release) {
		t.Fatal("record did not match its ticket and release")
	}
	if strings.Contains(record.TicketHash, ticket) || len(record.TicketHash) != 64 {
		t.Fatalf("resume record exposed ticket or invalid digest: %q", record.TicketHash)
	}
	otherTicket := "dca_install_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 1))
	if record.matches(otherTicket, release) {
		t.Fatal("record matched a different ticket")
	}
	otherRelease := release
	otherRelease.AgentSHA256 = strings.Repeat("b", 64)
	if record.matches(ticket, otherRelease) {
		t.Fatal("record matched a different embedded payload")
	}
	otherRelease = release
	otherRelease.Channel = ReleaseChannelStaging
	otherRelease.ServerURL = "https://api-staging.printerms.com"
	if record.matches(ticket, otherRelease) {
		t.Fatal("record matched a different release channel")
	}
	otherRelease = release
	otherRelease.ServerURL = "https://api-staging.printerms.com"
	if record.matches(ticket, otherRelease) {
		t.Fatal("record matched a different API origin")
	}
	tamperedRecord := record
	tamperedRecord.Channel = ReleaseChannelProduction
	tamperedRecord.ServerURL = "https://api-staging.printerms.com"
	if tamperedRecord.matches(ticket, release) {
		t.Fatal("record with a cross-channel API origin matched")
	}
}

func TestValidateDeviceTokenRequiresExactRandomMaterial(t *testing.T) {
	valid := "dca_live_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if err := validateDeviceToken(valid); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	for _, value := range []string{"", "dca_live_short", "dca_live_%%%", "Bearer " + valid} {
		if err := validateDeviceToken(value); err == nil {
			t.Fatalf("invalid token accepted: %q", value)
		}
	}
}

func TestParseDeviceTokenMarkerAcceptsOnlyAWellFormedToken(t *testing.T) {
	valid := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 7))
	for _, raw := range []string{valid, valid + "\n", " " + valid + "\r\n"} {
		if got, err := parseDeviceTokenMarker([]byte(raw)); err != nil || got != valid {
			t.Fatalf("parseDeviceTokenMarker(%q) = %q, %v, want the trimmed token", raw, got, err)
		}
	}
	invalid := []string{"", "stale-or-revoked-token", "dca_live_short", "dpapi:", "dpapi:v1:", "dpapi:v1:***", "dpapi:v2:QUJD"}
	if runtime.GOOS != "windows" {
		invalid = append(invalid, "dpapi:v1:"+base64.StdEncoding.EncodeToString([]byte(valid)))
	}
	for _, raw := range invalid {
		if got, err := parseDeviceTokenMarker([]byte(raw)); err == nil || got != "" {
			t.Fatalf("parseDeviceTokenMarker(%q) = %q, %v, want an error and no token", raw, got, err)
		}
	}
}

func bytesFilled(length int, value byte) []byte {
	result := make([]byte, length)
	for index := range result {
		result[index] = value
	}
	return result
}
