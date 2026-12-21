//go:build windows

package agent

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/client"
)

func tokenFileText(t *testing.T, a *Agent) string {
	t.Helper()
	raw, err := os.ReadFile(a.cfg.TokenPath())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

func assertProtected(t *testing.T, a *Agent, token string) {
	t.Helper()
	text := tokenFileText(t, a)
	if !strings.HasPrefix(text, "dpapi:v1:") || strings.Contains(text, token) {
		t.Fatalf("token file = %q, want a protected dpapi:v1: blob", text)
	}
	if got := a.cfg.LoadToken(); got != token {
		t.Fatalf("LoadToken = %q, want %q", got, token)
	}
}

func TestFirstAuthenticatedHeartbeatConvertsAPlaintextToken(t *testing.T) {
	server := newTokenServer(t, "dca_live_one")
	a := enrolledAgent(t, server, "dca_live_one")

	a.sendHeartbeat(context.Background())

	assertProtected(t, a, "dca_live_one")
	if got := heartbeatFields(t, a)["token_storage"]; got != "dpapi" {
		t.Fatalf("token_storage = %v, want dpapi once converted", got)
	}
	a.sendHeartbeat(context.Background())
	if !a.protectAllowed() {
		t.Fatal("the agent no longer authenticates after the conversion")
	}
}

func TestPlaintextTokenIsReportedAsFileUntilConverted(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	if got := heartbeatFields(t, a)["token_storage"]; got != "file" {
		t.Fatalf("token_storage = %v, want file before any conversion", got)
	}
}

func TestNoConversionWhileAnUpdateTransactionIsPending(t *testing.T) {
	server := newTokenServer(t, "dca_live_one")
	a := enrolledAgent(t, server, "dca_live_one")
	armProbation(t, a)

	a.sendHeartbeat(context.Background())

	if text := tokenFileText(t, a); text != "dca_live_one" {
		t.Fatalf("token file = %q, want it left as plaintext during probation", text)
	}
	if got := heartbeatFields(t, a)["token_storage"]; got != "file" {
		t.Fatalf("token_storage = %v, want file during probation", got)
	}
}

func TestRolledBackBinaryStillAuthenticatesAfterAFailedProbation(t *testing.T) {
	server := newTokenServer(t, "dca_live_one")
	a := enrolledAgent(t, server, "dca_live_one")
	probation := armProbation(t, a)

	a.sendHeartbeat(context.Background())
	if err := os.Remove(probation); err != nil {
		t.Fatal(err)
	}
	legacyToken := tokenFileText(t, a)
	if legacyToken != "dca_live_one" {
		t.Fatalf("token file = %q, the rolled-back reader would not find a plaintext token", legacyToken)
	}
	legacy := enrolledAgent(t, server, legacyToken)
	legacy.sendHeartbeat(context.Background())
	if !legacy.protectAllowed() {
		t.Fatal("the rolled-back reader did not authenticate with the token file content")
	}
}

func TestTokenIsConvertedAfterTheTransactionCommits(t *testing.T) {
	server := newTokenServer(t, "dca_live_one")
	a := enrolledAgent(t, server, "dca_live_one")
	probation := armProbation(t, a)
	a.sendHeartbeat(context.Background())
	if text := tokenFileText(t, a); text != "dca_live_one" {
		t.Fatalf("token file = %q, want plaintext while the transaction is pending", text)
	}

	if err := os.Remove(probation); err != nil {
		t.Fatal(err)
	}
	a.sendHeartbeat(context.Background())

	assertProtected(t, a, "dca_live_one")
	if got := heartbeatFields(t, a)["token_storage"]; got != "dpapi" {
		t.Fatalf("token_storage = %v, want dpapi after the commit", got)
	}
}

func TestTokenRotationDuringProbationStaysPlaintext(t *testing.T) {
	server := newTokenServer(t, "dca_live_one", "dca_live_two")
	a := enrolledAgent(t, server, "dca_live_one")
	armProbation(t, a)
	a.sendHeartbeat(context.Background())

	a.applyPendingTokenRotation(context.Background(), &client.RemoteTokenRotation{Token: "dca_live_two"})

	if text := tokenFileText(t, a); text != "dca_live_two" {
		t.Fatalf("token file = %q, want the rotated token as plaintext during probation", text)
	}
	if got := a.client.Token(); got != "dca_live_two" {
		t.Fatalf("client token = %q, want the rotated token", got)
	}
}

func TestTokenRotationOutsideProbationIsWrittenProtected(t *testing.T) {
	server := newTokenServer(t, "dca_live_one", "dca_live_two")
	a := enrolledAgent(t, server, "dca_live_one")
	a.sendHeartbeat(context.Background())

	a.applyPendingTokenRotation(context.Background(), &client.RemoteTokenRotation{Token: "dca_live_two"})

	assertProtected(t, a, "dca_live_two")
}

func TestRejectedRotationRestoresThePreviousProtectedToken(t *testing.T) {
	server := newTokenServer(t, "dca_live_one")
	a := enrolledAgent(t, server, "dca_live_one")
	a.sendHeartbeat(context.Background())

	a.applyPendingTokenRotation(context.Background(), &client.RemoteTokenRotation{Token: "dca_live_two"})

	if got := a.client.Token(); got != "dca_live_one" {
		t.Fatalf("client token = %q, want the previous credential restored", got)
	}
	if got := a.cfg.LoadToken(); got != "dca_live_one" {
		t.Fatalf("LoadToken = %q, want the previous token restored", got)
	}
}
