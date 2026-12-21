package agent

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func outboundFixture() proto.TelemetryBatch {
	at := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	device := proto.DeviceRef{Serial: "Z999ZZ00001", Manufacturer: "Xerox", Model: "VersaLink C405", IPAddress: "192.0.2.10"}
	total, pct := int64(123456789), int16(40)
	supply := func(name, color string) proto.SupplyReading {
		return proto.SupplyReading{Device: device, CapturedAt: at, SupplyName: name, SupplyClass: "toner", Color: color, LevelPct: &pct, Status: "ok"}
	}
	return proto.TelemetryBatch{
		BatchID: "b1", Kind: proto.KindSupplies, CapturedAt: at,
		Counters: []proto.CounterReading{{Device: device, CapturedAt: at, Total: &total, TotalUnit: "impressions", CounterRule: "builtin"}},
		Supplies: []proto.SupplyReading{
			supply("Black Toner Cartridge; SN Z999ZZ00012", "black"),
			supply("Black Toner Cartridge; SN Z999ZZ00013", "black"),
			supply("Cyan Toner", "cyan"), supply("Magenta Toner", "magenta"), supply("Yellow Toner", "yellow"),
		},
		Statuses: []proto.DeviceStatus{{Device: device, CapturedAt: at, Detail: "SC542 call 06-1234-5678",
			Alerts: []proto.StatusAlert{{Source: "printer_mib", Index: "1", Code: 503, Description: "SC542 toner SN Z999ZZ00014"}}}},
		Alerts: []proto.DeviceAlert{{Device: device, ObservedAt: at, Code: "SC542", Description: "Fuser 004-302 lot Z999ZZ00015"}},
	}
}

func TestOutboundMasksTextAndKeepsCountersByteIdentical(t *testing.T) {
	in := outboundFixture()
	out := outboundBatch(in, true)
	before, _ := json.Marshal(in.Counters)
	after, _ := json.Marshal(out.Counters)
	if string(before) != string(after) {
		t.Fatalf("counters changed:\n%s\n%s", before, after)
	}
	names := []string{out.Supplies[0].SupplyName, out.Supplies[1].SupplyName, out.Supplies[2].SupplyName}
	if !reflect.DeepEqual(names, []string{"Black Toner Cartridge; SN #", "Black Toner Cartridge; SN # (2)", "Cyan Toner"}) {
		t.Fatalf("supply names = %q", names)
	}
	if out.Statuses[0].Detail != "#" || out.Statuses[0].Alerts[0].Description != "SC542 toner SN #" ||
		out.Alerts[0].Description != "Fuser 004-302 lot #" || out.Alerts[0].Code != "SC542" {
		t.Fatalf("status = %+v, alerts = %+v", out.Statuses[0], out.Alerts[0])
	}
	if in.Supplies[0].SupplyName != "Black Toner Cartridge; SN Z999ZZ00012" {
		t.Fatal("the transform must not change the caller's batch")
	}
	if out.Supplies[0].Device.IPAddress != "192.0.2.10" {
		t.Fatal("the address stays when report_printer_address is on")
	}
	out.Kind = proto.KindSupplies
	out.Counters, out.Statuses, out.Alerts = nil, nil, nil
	if err := out.Validate(); err != nil {
		t.Fatalf("masked supplies must stay one valid snapshot: %v", err)
	}
}

func TestOutboundDropsPrinterAddressesWhenSwitchedOff(t *testing.T) {
	out := outboundBatch(outboundFixture(), false)
	refs := []proto.DeviceRef{out.Counters[0].Device, out.Supplies[0].Device, out.Statuses[0].Device, out.Alerts[0].Device}
	for _, ref := range refs {
		if ref.IPAddress != "" || ref.Serial != "Z999ZZ00001" {
			t.Fatalf("ref = %+v", ref)
		}
	}
}

func TestHeartbeatReportsTheLocalBoundaryAndSwitches(t *testing.T) {
	cfg := config.Bare()
	cfg.DataDir = t.TempDir()
	off := false
	cfg.Collection.Labels, cfg.Collection.ReportPrinterAddress = &off, &off
	cfg.Collection.Channels = []string{"snmp"}
	a := newTestAgent(t)
	a.cfg = cfg
	a.unidentified = map[string]*unidentifiedPrinter{"192.0.2.20": {host: "192.0.2.20", sysObjectID: "1.3.6.1.4.1.367.1.1", lastSeenAt: time.Now()}}
	health := a.heartbeatHealth()
	if health.BoundaryVersion != 1 || !reflect.DeepEqual(health.CollectionChannels, []string{"snmp"}) || health.LedgerState != "off" ||
		health.EvidenceProtocol != 0 || health.SecurityProtocol != proto.PostureSecurityProtocol {
		t.Fatalf("health = %+v", health)
	}
	if want := (proto.CollectionFlags{EnterpriseSubtree: true, Survey: true}); *health.CollectionFlags != want {
		t.Fatalf("flags = %+v", *health.CollectionFlags)
	}
	if len(health.UnidentifiedPrinters) != 0 {
		t.Fatalf("no printer address may leave with report_printer_address off: %+v", health.UnidentifiedPrinters)
	}
}
