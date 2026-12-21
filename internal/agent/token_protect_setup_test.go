package agent

import (
	"context"
	"os"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestInstalledSetupMarkerIsRequiredForProtectedWrites(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	if !a.installedSetupReadsProtectedToken() {
		t.Fatal("precondition: the fixture installation directory carries the Setup marker")
	}
	if err := os.Remove(config.SetupReadsProtectedTokenPath(a.installDir)); err != nil {
		t.Fatal(err)
	}
	a.sendHeartbeat(context.Background())
	if !a.protectAllowed() {
		t.Fatal("the rollback gate itself does not depend on the Setup marker")
	}
	if a.installedSetupReadsProtectedToken() || a.protectedWriteAllowed() {
		t.Fatal("a protected write is allowed although the installed Setup cannot read it")
	}
}

func TestAnUnknownInstallationDirectoryNeverAllowsProtectedWrites(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	a.installDir = ""
	a.sendHeartbeat(context.Background())
	if a.protectedWriteAllowed() {
		t.Fatal("protectedWriteAllowed = true without a known installation directory")
	}
}

func TestTokenRotationWithoutTheSetupMarkerIsPlaintext(t *testing.T) {
	server := newTokenServer(t, "dca_live_one", "dca_live_two")
	a := enrolledAgent(t, server, "dca_live_one")
	if err := os.Remove(config.SetupReadsProtectedTokenPath(a.installDir)); err != nil {
		t.Fatal(err)
	}
	a.sendHeartbeat(context.Background())

	a.applyPendingTokenRotation(context.Background(), &client.RemoteTokenRotation{Token: "dca_live_two"})

	raw, err := os.ReadFile(a.cfg.TokenPath())
	if err != nil || string(raw) != "dca_live_two" {
		t.Fatalf("token file = %q, %v, want the rotated plaintext token", raw, err)
	}
}

func TestExecutableDirectoryIsTheTestBinaryDirectory(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Skip("os.Executable is unavailable here")
	}
	got := executableDirectory()
	if got == "" {
		t.Fatal("executableDirectory returned nothing although os.Executable works")
	}
	if info, statErr := os.Stat(got); statErr != nil || !info.IsDir() {
		t.Fatalf("executableDirectory = %q (executable %q) is not a directory: %v", got, executable, statErr)
	}
}
