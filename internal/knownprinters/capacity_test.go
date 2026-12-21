package knownprinters

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0079
func TestThousandMaximumMetadataPrintersSurviveRestart(t *testing.T) {
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "known_devices.json")
	hints := make([]Hint, 1000)
	for i := range hints {
		serial := fmt.Sprintf("%04d", i) + strings.Repeat("&", 252)
		host := fmt.Sprintf("10.42.%d.%d", i/254, i%254+1)
		hints[i] = Hint{Serial: serial, Manufacturer: strings.Repeat("&", 128), Model: strings.Repeat("&", 512),
			SysObjectID: strings.Repeat("&", 256), SysDescr: strings.Repeat("&", 1024), Firmware: strings.Repeat("&", 256),
			Host: host, IdentitySource: "snmp", SNMPAvailable: true, SNMPVersion: snmp.V2c, CommunityIndex: 0,
			LastSeenAt: now, LastCounterAt: now.Add(-time.Hour), LastSupplyAt: now.Add(-time.Hour), CounterPending: true, SupplyPending: true,
			IPPTarget: Target{Host: host, ResourcePath: "/" + strings.Repeat("&", 1023), ServerName: strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61), Secure: true},
		}
		if i >= 800 {
			hints[i].Host = "127.0.0.1"
			hints[i].IdentitySource = "ipp"
			hints[i].SNMPAvailable = false
			hints[i].SNMPVersion = ""
			hints[i].CommunityIndex = -1
			hints[i].IPPTarget = Target{Host: "127.0.0.1", Port: 60042, ResourcePath: "/" + strings.Repeat("&", 1023), Transport: printeripp.TransportIPPUSB, ConnectorSerial: serial, ConnectorHWID: "1234&abcd"}
		}
	}
	if err := NewStore(path).Save(hints); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := NewStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(restored) != len(hints) {
		t.Fatalf("restored %d/%d printers", len(restored), len(hints))
	}
	expected := map[string]Hint{}
	for _, hint := range hints {
		expected[hint.Serial] = hint
	}
	for _, hint := range restored {
		before, found := expected[hint.Serial]
		if !found || hint.Host != before.Host || hint.SysDescr != before.SysDescr || hint.IPPTarget != before.IPPTarget || !hint.CounterPending || !hint.SupplyPending {
			t.Fatal("printer identity, route or pending work lost")
		}
		delete(expected, hint.Serial)
	}
	if len(expected) != 0 {
		t.Fatal("duplicate restored identity")
	}
	t.Logf("1000 maximum-metadata printers, including 200 local USB routes: %d bytes", stat.Size())
}
