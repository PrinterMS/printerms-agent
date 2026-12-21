package agent

import (
	"context"
	"os"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestProtectAllowedStaysFalseWhileSetupHoldsTokenProtection(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	if err := config.HoldTokenProtection(a.cfg.DataDir); err != nil {
		t.Fatal(err)
	}
	a.sendHeartbeat(context.Background())
	if a.protectAllowed() {
		t.Fatal("protectAllowed = true while Windows Setup holds an upgrade transaction open")
	}
	if err := config.ReleaseTokenProtectionHold(a.cfg.DataDir); err != nil {
		t.Fatal(err)
	}
	if !a.protectAllowed() {
		t.Fatal("protectAllowed = false after Setup released its hold")
	}
}

func TestProtectAllowedIsFalseWithoutConfiguration(t *testing.T) {
	a := newTestAgent(t)
	a.authenticatedHeartbeatSeen.Store(true)
	if a.protectAllowed() {
		t.Fatal("protectAllowed = true without a configuration")
	}
	if got := a.tokenStorage(); got != config.TokenStorageFile {
		t.Fatalf("tokenStorage = %q without a configuration, want file", got)
	}
}

func TestHeartbeatReportsAProtectedTokenFileAsDPAPI(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	if err := os.WriteFile(a.cfg.TokenPath(), []byte("dpapi:v1:AQAAANCMnd8BFdERjHoAwE/Cl+s="), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := heartbeatFields(t, a)["token_storage"]; got != "dpapi" {
		t.Fatalf("token_storage = %v, want dpapi for a protected token file", got)
	}
}

func TestTokenRotationWithoutPlatformProtectionStaysPlaintext(t *testing.T) {
	if config.TokenProtectionAvailable() {
		t.Skip("platform protection exists here; see token_protect_windows_test.go")
	}
	server := newTokenServer(t, "dca_live_one", "dca_live_two")
	a := enrolledAgent(t, server, "dca_live_one")
	a.sendHeartbeat(context.Background())
	if !a.protectAllowed() {
		t.Fatal("precondition: protectAllowed should be true")
	}

	a.applyPendingTokenRotation(context.Background(), &client.RemoteTokenRotation{Token: "dca_live_two"})

	raw, err := os.ReadFile(a.cfg.TokenPath())
	if err != nil || string(raw) != "dca_live_two" {
		t.Fatalf("token file = %q, %v, want the rotated plaintext token", raw, err)
	}
	if got := a.client.Token(); got != "dca_live_two" {
		t.Fatalf("client token = %q, want the rotated token", got)
	}
}
