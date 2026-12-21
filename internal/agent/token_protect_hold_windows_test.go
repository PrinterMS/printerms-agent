//go:build windows

package agent

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestNoConversionWhileSetupHoldsAnUpgradeOpen(t *testing.T) {
	server := newTokenServer(t, "dca_live_one")
	a := enrolledAgent(t, server, "dca_live_one")
	if err := config.HoldTokenProtection(a.cfg.DataDir); err != nil {
		t.Fatal(err)
	}

	a.sendHeartbeat(context.Background())

	if text := tokenFileText(t, a); text != "dca_live_one" {
		t.Fatalf("token file = %q, want plaintext while Setup holds the upgrade open", text)
	}
	legacy := enrolledAgent(t, server, tokenFileText(t, a))
	legacy.sendHeartbeat(context.Background())
	if !legacy.authenticatedHeartbeatSeen.Load() {
		t.Fatal("the rolled-back reader did not authenticate with the token file content")
	}
}

func TestTokenIsConvertedAfterSetupCommitsTheUpgrade(t *testing.T) {
	server := newTokenServer(t, "dca_live_one")
	a := enrolledAgent(t, server, "dca_live_one")
	if err := config.HoldTokenProtection(a.cfg.DataDir); err != nil {
		t.Fatal(err)
	}
	a.sendHeartbeat(context.Background())
	if err := config.ReleaseTokenProtectionHold(a.cfg.DataDir); err != nil {
		t.Fatal(err)
	}

	a.sendHeartbeat(context.Background())

	assertProtected(t, a, "dca_live_one")
}

func TestConversionLeavesATokenFileThatDiffersFromTheClientToken(t *testing.T) {
	server := newTokenServer(t, "dca_live_one")
	a := enrolledAgent(t, server, "dca_live_one")
	a.sendHeartbeat(context.Background())
	if err := os.WriteFile(a.cfg.TokenPath(), []byte("dca_live_other"), 0o600); err != nil {
		t.Fatal(err)
	}

	a.protectStoredToken()

	if text := tokenFileText(t, a); text != "dca_live_other" || strings.HasPrefix(text, "dpapi:") {
		t.Fatalf("token file = %q, want the differing plaintext token left unchanged", text)
	}
}
