package proto

import "testing"

func TestDesktopIntegrationHealthValidation(t *testing.T) {
	for _, test := range []struct {
		name     string
		protocol int
		tray     string
		shortcut string
		valid    bool
	}{
		{"older agent", 0, "", "", true},
		{"capability without a Setup record", DesktopIntegrationProtocolVersion, "", "", true},
		{"complete", DesktopIntegrationProtocolVersion, DesktopIntegrationOK, DesktopIntegrationOK, true},
		{"degraded tray", DesktopIntegrationProtocolVersion, DesktopIntegrationFailed, DesktopIntegrationOK, true},
		{"degraded shortcut", DesktopIntegrationProtocolVersion, DesktopIntegrationOK, DesktopIntegrationFailed, true},
		{"state without capability", 0, DesktopIntegrationFailed, "", false},
		{"unknown state", DesktopIntegrationProtocolVersion, "broken", "", false},
		{"unknown protocol", DesktopIntegrationProtocolVersion + 1, "", "", false},
		{"negative protocol", -1, "", "", false},
	} {
		batch := TelemetryBatch{BatchID: "desktop-integration", Kind: KindHeartbeat, Health: &AgentHealth{
			DesktopIntegrationProtocol: test.protocol, TrayIconState: test.tray, StatusShortcutState: test.shortcut,
		}}
		if err := batch.Validate(); (err == nil) != test.valid {
			t.Fatalf("%s: Validate() error = %v, want valid=%v", test.name, err, test.valid)
		}
	}
}
