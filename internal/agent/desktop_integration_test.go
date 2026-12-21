package agent

import (
	"os"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
)

func withDesktopIntegrationReported(t *testing.T, reported bool) {
	t.Helper()
	previous := desktopIntegrationReported
	desktopIntegrationReported = reported
	t.Cleanup(func() { desktopIntegrationReported = previous })
}

func TestHeartbeatHealthReportsTheSetupDesktopIntegrationResult(t *testing.T) {
	withDesktopIntegrationReported(t, true)
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}

	health := a.heartbeatHealth()
	if health.DesktopIntegrationProtocol != proto.DesktopIntegrationProtocolVersion || health.TrayIconState != "" || health.StatusShortcutState != "" {
		t.Fatalf("without a Setup record the heartbeat = protocol %d, tray %q, shortcut %q; want the capability and no states",
			health.DesktopIntegrationProtocol, health.TrayIconState, health.StatusShortcutState)
	}

	encoded, err := windowslayout.DesktopIntegration{TrayIcon: proto.DesktopIntegrationFailed, StatusShortcut: proto.DesktopIntegrationOK}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(windowslayout.DesktopIntegrationPath(a.cfg.DataDir), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	health = a.heartbeatHealth()
	if health.TrayIconState != proto.DesktopIntegrationFailed || health.StatusShortcutState != proto.DesktopIntegrationOK {
		t.Fatalf("heartbeat tray %q, shortcut %q; want the recorded Setup result", health.TrayIconState, health.StatusShortcutState)
	}
	batch := proto.TelemetryBatch{BatchID: "heartbeat", Kind: proto.KindHeartbeat, Health: health}
	if err := batch.Validate(); err != nil {
		t.Fatalf("heartbeat with a desktop integration result is invalid: %v", err)
	}
}

func TestHeartbeatHealthLeavesDesktopIntegrationOutOffWindows(t *testing.T) {
	withDesktopIntegrationReported(t, false)
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}
	encoded, err := windowslayout.DesktopIntegrationResult(nil, nil).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(windowslayout.DesktopIntegrationPath(a.cfg.DataDir), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	health := a.heartbeatHealth()
	if health.DesktopIntegrationProtocol != 0 || health.TrayIconState != "" || health.StatusShortcutState != "" {
		t.Fatalf("a platform without a tray reported desktop integration: %+v", health)
	}
}
