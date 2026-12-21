package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const unidentifiedSysObjectID = "1.3.6.1.4.1.55555.1.1"

func serialLessMIB() map[string]snmp.PDU {
	return map[string]snmp.PDU{
		snmp.OIDSysObjectID:        snmp.StrPDU(snmp.OIDSysObjectID, unidentifiedSysObjectID),
		snmp.OIDSysDescr:           snmp.StrPDU(snmp.OIDSysDescr, "Acme LaserJet 9"),
		snmp.OIDPrtMarkerLifeCount: snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 1200),
		oidHrPrinterStatus:         snmp.IntPDU(oidHrPrinterStatus, 3),
	}
}

func unidentifiedIdentity(host string) discovery.Identity {
	return discovery.Identity{
		Host: host, SysObjectID: unidentifiedSysObjectID, Manufacturer: "Acme", Model: "LaserJet\t9",
		Version: snmp.V2c, Community: "public", SNMPAvailable: true, IdentitySource: discovery.IdentitySourceSNMP,
	}
}

func TestUnidentifiedRegistryRecordsPrunesAndReports(t *testing.T) {
	a := newTestAgent(t)
	now := time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	a.mu.Lock()
	a.recordUnidentifiedLocked(unidentifiedIdentity("192.0.2.20"), now)
	a.recordUnidentifiedLocked(unidentifiedIdentity("192.0.2.10"), now)
	a.recordUnidentifiedLocked(discovery.Identity{Host: "192.0.2.30"}, now)
	a.recordUnidentifiedLocked(unidentifiedIdentity("fd00::5"), now)
	a.mu.Unlock()

	health := a.unidentifiedHealth()
	if len(a.unidentified) != 3 || len(health) != 2 || health[0].IPAddress != "192.0.2.10" || health[0].Model != "LaserJet 9" {
		t.Fatalf("health = %+v, want two sorted, sanitized entries", health)
	}
	if err := (proto.TelemetryBatch{BatchID: "b", Kind: proto.KindHeartbeat, Health: &proto.AgentHealth{
		UnidentifiedPrinterProtocol: 1, UnidentifiedPrinters: health,
	}}).Validate(); err != nil {
		t.Fatalf("reported list fails the wire contract: %v", err)
	}

	a.mu.Lock()
	a.pruneUnidentifiedLocked(map[string]bool{}, map[string]bool{"192.0.2.10": true}, map[string]bool{"192.0.2.20": true, "fd00::5": true}, now)
	left := len(a.unidentified)
	a.recordUnidentifiedLocked(unidentifiedIdentity("192.0.2.50"), now)
	a.pruneUnidentifiedLocked(nil, nil, nil, now.Add(knownPrinterRetention+time.Hour))
	expired := len(a.unidentified)
	a.mu.Unlock()
	if left != 0 || expired != 0 {
		t.Fatalf("prune left %d then %d entries, want 0 and 0", left, expired)
	}
}

func TestUnidentifiedRegistryIsBounded(t *testing.T) {
	a := newTestAgent(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := 0; i < proto.MaxUnidentifiedPrinters+5; i++ {
		a.recordUnidentifiedLocked(unidentifiedIdentity("10.0.0."+strconv.Itoa(i+1)), time.Now())
	}
	if len(a.unidentified) != proto.MaxUnidentifiedPrinters {
		t.Fatalf("registry holds %d entries, want %d", len(a.unidentified), proto.MaxUnidentifiedPrinters)
	}
}

func unidentifiedWalkAgent(t *testing.T, session mapSession) *Agent {
	t.Helper()
	a := newTestAgent(t)
	a.cfg = &config.Config{Support: config.SupportConfig{DeviceWalks: config.DeviceWalksEnabled}}
	a.dialFn = func(*device) (snmp.Session, error) { return session, nil }
	a.mu.Lock()
	a.recordUnidentifiedLocked(unidentifiedIdentity("192.0.2.77"), time.Now())
	a.mu.Unlock()
	return a
}

func TestPerformDeviceWalkWalksAnUnidentifiedPrinterByAddress(t *testing.T) {
	a := unidentifiedWalkAgent(t, mapSession(serialLessMIB()))

	upload, reason := a.performDeviceWalk(context.Background(), client.RemoteDeviceWalk{
		RequestID: walkRequestID, Host: "192.0.2.77", SysObjectID: unidentifiedSysObjectID,
	})

	if reason != "" {
		t.Fatalf("reason = %q, want a walk", reason)
	}
	raw, _ := json.Marshal(upload.Fixture)
	if !strings.Contains(string(raw), `"level":"field"`) || !strings.Contains(string(raw), "SANITIZED-1") {
		t.Fatalf("unidentified walk is not a field fixture with the placeholder serial: %s", raw)
	}
}

func TestPerformDeviceWalkRefusesUnsafeUnidentifiedRequests(t *testing.T) {
	cases := []struct {
		name    string
		request client.RemoteDeviceWalk
		mutate  func(map[string]snmp.PDU)
		reason  string
	}{
		{"address never reported", client.RemoteDeviceWalk{RequestID: walkRequestID, Host: "192.0.2.78", SysObjectID: unidentifiedSysObjectID}, nil, walkFailDeviceNotFound},
		{"other model reported there", client.RemoteDeviceWalk{RequestID: walkRequestID, Host: "192.0.2.77", SysObjectID: "1.3.6.1.4.1.11.1"}, nil, walkFailDeviceNotFound},
		{"another printer took the address", client.RemoteDeviceWalk{RequestID: walkRequestID, Host: "192.0.2.77", SysObjectID: unidentifiedSysObjectID},
			func(mib map[string]snmp.PDU) {
				mib[snmp.OIDSysObjectID] = snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.11.1")
			}, walkFailIdentityMismatch},
		{"printer now reports a serial", client.RemoteDeviceWalk{RequestID: walkRequestID, Host: "192.0.2.77", SysObjectID: unidentifiedSysObjectID},
			func(mib map[string]snmp.PDU) {
				mib[snmp.OIDPrtGeneralSerialNumber] = snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, "NOW-KNOWN")
			}, walkFailIdentityMismatch},
		{"printing", client.RemoteDeviceWalk{RequestID: walkRequestID, Host: "192.0.2.77", SysObjectID: unidentifiedSysObjectID},
			func(mib map[string]snmp.PDU) { mib[oidHrPrinterStatus] = snmp.IntPDU(oidHrPrinterStatus, 4) }, walkRetryLater},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mib := serialLessMIB()
			if tc.mutate != nil {
				tc.mutate(mib)
			}
			a := unidentifiedWalkAgent(t, mapSession(mib))
			if _, reason := a.performDeviceWalk(context.Background(), tc.request); reason != tc.reason {
				t.Fatalf("reason = %q, want %q", reason, tc.reason)
			}
		})
	}
}

func TestValidDeviceWalkRequestShapes(t *testing.T) {
	for _, tc := range []struct {
		request client.RemoteDeviceWalk
		want    bool
	}{
		{client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1"}, true},
		{client.RemoteDeviceWalk{RequestID: walkRequestID, Host: "192.0.2.7", SysObjectID: unidentifiedSysObjectID}, true},
		{client.RemoteDeviceWalk{RequestID: walkRequestID, Host: "192.0.2.7"}, false},
		{client.RemoteDeviceWalk{RequestID: walkRequestID, Host: "printer.local", SysObjectID: unidentifiedSysObjectID}, false},
		{client.RemoteDeviceWalk{RequestID: walkRequestID, Host: "192.0.2.7", SysObjectID: "1.3.6.1.2.1.1"}, false},
		{client.RemoteDeviceWalk{RequestID: "short", Serial: "G1"}, false},
	} {
		if got := validDeviceWalkRequest(tc.request); got != tc.want {
			t.Errorf("validDeviceWalkRequest(%+v) = %t, want %t", tc.request, got, tc.want)
		}
	}
}

func TestHeartbeatReportsUnidentifiedPrinterCapability(t *testing.T) {
	a := unidentifiedWalkAgent(t, mapSession(serialLessMIB()))
	health := a.heartbeatHealth()
	if health.UnidentifiedPrinterProtocol != proto.UnidentifiedPrinterProtocolVersion || len(health.UnidentifiedPrinters) != 1 {
		t.Fatalf("heartbeat health = protocol %d, %d printers", health.UnidentifiedPrinterProtocol, len(health.UnidentifiedPrinters))
	}
}

func TestStillUnidentifiedTreatsSilenceAsUnreadable(t *testing.T) {
	entry := unidentifiedPrinter{sysObjectID: unidentifiedSysObjectID}
	if got := stillUnidentified(&walkFakeSession{silent: true}, entry); got != identityUnreadable {
		t.Fatalf("silent printer = %v, want unreadable", got)
	}
	if got := stillUnidentified(mapSession(serialLessMIB()), entry); got != identityProven {
		t.Fatalf("same serial-less printer = %v, want proven", got)
	}
}
