package main

import (
	"path/filepath"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

func TestWriteExclusiveCreatesPrivateValidFixtureAndRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.json")
	fixture := snmpfixture.Fixture{
		SchemaVersion: snmpfixture.SchemaVersion,
		ID:            "capture-test",
		Evidence: snmpfixture.Evidence{
			Level:      "captured",
			CapturedAt: "2026-07-14T10:00:00Z",
		},
		Device: snmpfixture.Device{
			Manufacturer: "Test",
			Model:        "Model",
			Firmware:     "1",
			Serial:       "SANITIZED-capture-test",
		},
	}

	if err := writeExclusive(path, fixture); err != nil {
		t.Fatalf("writeExclusive() error = %v", err)
	}
	secondErr := writeExclusive(path, fixture)

	if secondErr == nil {
		t.Fatal("writeExclusive() overwrote an existing evidence file")
	}
	if err := atomicfile.ValidatePrivate(path); err != nil {
		t.Fatalf("fixture privacy: %v", err)
	}
	if _, err := snmpfixture.Load(path); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestDialConfigCarriesSNMPV3ContextAndSecurity(t *testing.T) {
	t.Setenv("DCA_CAPTURE_SNMP_V3_USERNAME", "monitor")
	t.Setenv("DCA_CAPTURE_SNMP_V3_CONTEXT_NAME", "MFP")
	t.Setenv("DCA_CAPTURE_SNMP_V3_AUTH_PROTOCOL", "SHA256")
	t.Setenv("DCA_CAPTURE_SNMP_V3_AUTH_PASSPHRASE", "authsecret")
	t.Setenv("DCA_CAPTURE_SNMP_V3_PRIV_PROTOCOL", "AES256")
	t.Setenv("DCA_CAPTURE_SNMP_V3_PRIV_PASSPHRASE", "privsecret")

	config, err := dialConfig(captureOptions{host: "192.0.2.10", version: snmp.V3})
	if err != nil {
		t.Fatalf("dialConfig() error = %v", err)
	}
	if config.V3 == nil || config.V3.ContextName != "MFP" {
		t.Fatalf("dialConfig() v3 = %+v, want context MFP", config.V3)
	}
	if err := snmp.ValidateV3Credentials(config.V3); err != nil {
		t.Fatalf("fixture V3 credentials should pass production validation: %v", err)
	}
}
