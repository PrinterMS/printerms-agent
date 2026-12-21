//go:build windows

package agent

import (
	"context"
	"os"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestNoConversionWhenTheInstalledSetupCannotReadAProtectedToken(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	if err := os.Remove(config.SetupReadsProtectedTokenPath(a.installDir)); err != nil {
		t.Fatal(err)
	}

	a.sendHeartbeat(context.Background())
	a.sendHeartbeat(context.Background())

	if text := tokenFileText(t, a); text != "dca_live_one" {
		t.Fatalf("token file = %q, want plaintext for an older installed Setup", text)
	}
	if got := heartbeatFields(t, a)["token_storage"]; got != "file" {
		t.Fatalf("token_storage = %v, want file", got)
	}

	if err := config.MarkSetupReadsProtectedToken(a.installDir); err != nil {
		t.Fatal(err)
	}
	a.sendHeartbeat(context.Background())
	assertProtected(t, a, "dca_live_one")
}
