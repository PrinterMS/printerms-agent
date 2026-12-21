package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestIPPFallbackQueuesCounterWhenSNMPIsUnavailable(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("SNMP unavailable") }
	total := int64(98765)
	a.ippQueryFn = func(_ context.Context, host, serial string) (printeripp.Snapshot, error) {
		if host != "192.0.2.20" || serial != "SER-IPP" {
			t.Fatalf("unexpected identity request: %s %s", host, serial)
		}
		return printeripp.Snapshot{Serial: serial, Counter: &total}, nil
	}
	d := &device{serial: "SER-IPP", host: "192.0.2.20", manufacturer: "Example", model: "IPP Printer"}

	answered := a.pollCountersFor(context.Background(), []*device{d}, true)
	if len(answered) != 1 {
		t.Fatalf("pollCountersFor() answered = %v", answered)
	}
	batches := queuedBatches(t, a)
	counterBatch := batchOfKind(t, batches, proto.KindCounters)
	if len(counterBatch.Counters) != 1 || counterBatch.Counters[0].Total == nil || *counterBatch.Counters[0].Total != total ||
		counterBatch.Counters[0].HasSplit {
		t.Fatalf("unexpected IPP counter: %+v", counterBatch.Counters)
	}
	capabilityBatch := batchOfKind(t, batches, proto.KindCapabilities)
	if len(capabilityBatch.Capabilities) != 1 || capabilityBatch.Capabilities[0].Source != proto.CapabilitySourceIPP ||
		capabilityBatch.Capabilities[0].State != proto.CapabilityStateAvailable {
		t.Fatalf("unexpected IPP counter capability: %+v", capabilityBatch.Capabilities)
	}
}

func TestIPPDisabledMakesNoFallbackAttempt(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{IPP: config.IPPConfig{Disabled: true}}
	a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("SNMP unavailable") }
	called := false
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		called = true
		return printeripp.Snapshot{}, nil
	}

	a.pollCountersFor(context.Background(), []*device{{serial: "SER-IPP", host: "192.0.2.20"}}, true)
	if called {
		t.Fatal("IPP query ran while disabled")
	}
	if batches := queuedBatches(t, a); len(batches) != 0 {
		t.Fatalf("disabled IPP fallback queued data: %+v", batches)
	}
}

func TestIPPFallbackQueuesNormalizedTonerWhenSNMPIsUnavailable(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("SNMP unavailable") }
	pct := int16(62)
	level, maxCapacity := int64(62), int64(100)
	a.ippQueryFn = func(_ context.Context, _, serial string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: serial, Supplies: []printeripp.Supply{{
			Name: "black toner", Class: "toner", Color: "black", Pct: &pct, Status: "ok",
			LevelRaw: &level, MaxCapacity: &maxCapacity, Unit: "percent",
		}}}, nil
	}
	d := &device{serial: "SER-IPP", host: "192.0.2.20", manufacturer: "Example", model: "IPP Printer"}

	answered := a.pollSuppliesFor(context.Background(), []*device{d}, true)
	if len(answered) != 1 {
		t.Fatalf("pollSuppliesFor() answered = %v", answered)
	}
	batches := queuedBatches(t, a)
	supplyBatch := batchOfKind(t, batches, proto.KindSupplies)
	if len(supplyBatch.Supplies) != 1 || supplyBatch.Supplies[0].LevelPct == nil ||
		*supplyBatch.Supplies[0].LevelPct != 62 || supplyBatch.Supplies[0].SupplyClass != "toner" {
		t.Fatalf("unexpected IPP supply: %+v", supplyBatch.Supplies)
	}
	capabilityBatch := batchOfKind(t, batches, proto.KindCapabilities)
	if capabilityBatch.Capabilities[0].Source != proto.CapabilitySourceIPP ||
		capabilityBatch.Capabilities[0].DefinitionVersion != ippCapabilityDefinitionVersion {
		t.Fatalf("unexpected IPP toner capability: %+v", capabilityBatch.Capabilities)
	}
}

func TestIPPFallbackReplacesIncompleteSNMPTonerSnapshot(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) {
		return &partialColorSupplySession{serial: "SER-PARTIAL"}, nil
	}
	pct := int16(60)
	a.ippQueryFn = func(_ context.Context, _, serial string) (printeripp.Snapshot, error) {
		supplies := make([]printeripp.Supply, 0, 4)
		for _, color := range []string{"black", "cyan", "magenta", "yellow"} {
			supplies = append(supplies, printeripp.Supply{
				Name: color + " toner", Class: "toner", Color: color, Pct: &pct, Status: "ok",
			})
		}
		return printeripp.Snapshot{Serial: serial, Supplies: supplies}, nil
	}
	d := &device{serial: "SER-PARTIAL", host: "192.0.2.30", manufacturer: "Example"}

	answered := a.pollSuppliesFor(context.Background(), []*device{d}, true)
	if len(answered) != 1 {
		t.Fatalf("pollSuppliesFor() answered = %v", answered)
	}
	batches := queuedBatches(t, a)
	supplyBatch := batchOfKind(t, batches, proto.KindSupplies)
	if len(supplyBatch.Supplies) != 4 {
		t.Fatalf("incomplete SNMP set was queued instead of complete IPP set: %+v", supplyBatch.Supplies)
	}
	capability := batchOfKind(t, batches, proto.KindCapabilities).Capabilities[0]
	if capability.Source != proto.CapabilitySourceIPP || capability.State != proto.CapabilityStateAvailable {
		t.Fatalf("fallback capability = %+v", capability)
	}
}

type partialColorSupplySession struct {
	serial string
}

func (session *partialColorSupplySession) Get(oids []string) ([]snmp.PDU, error) {
	return serialOnly(session.serial).Get(oids)
}

func (session *partialColorSupplySession) Walk(root string) ([]snmp.PDU, error) {
	if root == snmp.OIDPrtMarkerColorantVal {
		return []snmp.PDU{
			snmp.StrPDU(root+".1.1", "black"),
			snmp.StrPDU(root+".1.2", "cyan"),
		}, nil
	}
	if root != "1.3.6.1.2.1.43.11.1.1" {
		return nil, nil
	}
	var result []snmp.PDU
	for index, color := range []string{"black", "cyan"} {
		suffix := fmt.Sprintf("1.%d", index+1)
		result = append(result,
			snmp.StrPDU(snmp.ColSuppliesDescription+"."+suffix, color+" toner"),
			snmp.IntPDU(snmp.ColSuppliesType+"."+suffix, 3),
			snmp.IntPDU(snmp.ColSuppliesColorantIdx+"."+suffix, int64(index+1)),
			snmp.IntPDU(snmp.ColSuppliesLevel+"."+suffix, 50),
			snmp.IntPDU(snmp.ColSuppliesMaxCapacity+"."+suffix, 100),
			snmp.IntPDU(snmp.ColSuppliesSupplyUnit+"."+suffix, 19),
		)
	}
	return result, nil
}

func (session *partialColorSupplySession) Close() error { return nil }

func TestIPPStatusReasonsAreSourceIsolatedAndAuthoritativeOnlyWhenComplete(t *testing.T) {
	tests := []struct {
		name            string
		snapshot        printeripp.Snapshot
		wantIPPComplete bool
		wantAlerts      int
	}{
		{
			name: "complete fault snapshot",
			snapshot: printeripp.Snapshot{
				Serial: "SER-IPP", State: "stopped", ReasonsComplete: true,
				Reasons: []printeripp.Reason{{Keyword: "media-jam", Severity: 3}},
			},
			wantIPPComplete: true,
			wantAlerts:      1,
		},
		{
			name:            "incomplete reasons never clear",
			snapshot:        printeripp.Snapshot{Serial: "SER-IPP", State: "stopped"},
			wantIPPComplete: false,
			wantAlerts:      0,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			a := newTestAgent(t)
			a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("SNMP unavailable") }
			a.ippQueryFn = func(_ context.Context, _, _ string) (printeripp.Snapshot, error) {
				return test.snapshot, nil
			}
			d := &device{serial: "SER-IPP", host: "192.0.2.20", manufacturer: "Example", model: "IPP Printer"}

			a.pollStatusFor(context.Background(), []*device{d}, true)
			statusBatch := batchOfKind(t, queuedBatches(t, a), proto.KindStatus)
			if len(statusBatch.Statuses) != 1 {
				t.Fatalf("unexpected statuses: %+v", statusBatch.Statuses)
			}
			status := statusBatch.Statuses[0]
			if slices.Contains(status.AlertSourcesCollected, proto.AlertSourceIPP) != test.wantIPPComplete ||
				len(status.Alerts) != test.wantAlerts {
				t.Fatalf("unexpected source lifecycle: %+v", status)
			}
			if test.wantAlerts == 1 && (status.Alerts[0].Source != proto.AlertSourceIPP ||
				status.Alerts[0].Index != "media-jam") {
				t.Fatalf("unexpected IPP alert: %+v", status.Alerts)
			}
		})
	}
}

func TestIPPOnlyDiscoveredPrinterQueuesAllSignalsWithoutSNMP(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) {
		t.Fatal("IPP-only printer attempted an SNMP dial")
		return nil, nil
	}
	pct := int16(58)
	total := int64(43210)
	a.ippQueryFn = func(_ context.Context, _, serial string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{
			Serial: serial, Counter: &total, State: "stopped", ReasonsComplete: true,
			Supplies: []printeripp.Supply{{Name: "black toner", Class: "toner", Color: "black", Pct: &pct, Status: "ok"}},
			Reasons:  []printeripp.Reason{{Keyword: "media-jam", Severity: 3}},
		}, nil
	}
	d := &device{
		serial: "IPP-ONLY-1", host: "192.0.2.70", identitySource: discovery.IdentitySourceIPP,
	}

	if answered := a.pollCountersFor(context.Background(), []*device{d}, true); len(answered) != 1 {
		t.Fatalf("counter answers = %v", answered)
	}
	if answered := a.pollSuppliesFor(context.Background(), []*device{d}, true); len(answered) != 1 {
		t.Fatalf("supply answers = %v", answered)
	}
	a.pollStatusFor(context.Background(), []*device{d}, true)

	if got := batchesOfKind(t, a, proto.KindCounters); len(got) != 1 || *got[0].Counters[0].Total != total {
		t.Fatalf("counter batches = %+v", got)
	}
	if got := batchesOfKind(t, a, proto.KindSupplies); len(got) != 1 || *got[0].Supplies[0].LevelPct != pct {
		t.Fatalf("supply batches = %+v", got)
	}
	statuses := batchesOfKind(t, a, proto.KindStatus)
	if len(statuses) != 1 || len(statuses[0].Statuses[0].Alerts) != 1 ||
		!slices.Contains(statuses[0].Statuses[0].AlertSourcesCollected, proto.AlertSourceIPP) {
		t.Fatalf("status batches = %+v", statuses)
	}
}

func TestIPPDiscoveredPrinterRejectsEverySignalWhenIPPReproofFails(t *testing.T) {
	a := newTestAgent(t)
	dialed := false
	a.dialFn = func(*device) (snmp.Session, error) {
		dialed = true
		return &tierFakeSession{lifeCount: 999, tonerLevel: 99, printerStatus: 3}, nil
	}
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{}, errors.New("IPP identity unavailable")
	}
	d := &device{
		serial: "IPP-GATED-1", host: "192.0.2.71", identitySource: discovery.IdentitySourceIPP,
		snmpAvailable: true,
	}

	a.pollCountersFor(context.Background(), []*device{d}, true)
	a.pollSuppliesFor(context.Background(), []*device{d}, true)
	a.pollStatusFor(context.Background(), []*device{d}, true)

	if dialed {
		t.Fatal("SNMP was read before the required IPP serial was re-proven")
	}
	if batches := queuedBatches(t, a); len(batches) != 0 {
		t.Fatalf("unproven IPP identity queued telemetry: %+v", batches)
	}
}

func TestIPPIdentityCanAuthorizeSNMPMeasurementsWithoutMislabelingTheirSource(t *testing.T) {
	a := newTestAgent(t)
	d := &device{
		serial: "IPP-SERIAL-SNMP-DATA", host: "192.0.2.72", manufacturer: "Example",
		identitySource: discovery.IdentitySourceIPP, snmpAvailable: true,
	}
	a.dialFn = func(*device) (snmp.Session, error) {
		return &tierFakeSession{printerStatus: 3, lifeCount: 321, tonerLevel: 67}, nil
	}
	a.ippQueryFn = func(_ context.Context, _, serial string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: serial, State: "idle"}, nil
	}

	a.pollCountersFor(context.Background(), []*device{d}, true)
	a.pollSuppliesFor(context.Background(), []*device{d}, true)

	metrics := map[string]proto.CapabilityReading{}
	for _, batch := range batchesOfKind(t, a, proto.KindCapabilities) {
		for _, reading := range batch.Capabilities {
			metrics[reading.Metric] = reading
		}
	}
	if metrics[proto.CapabilityMetricCounter].Source != proto.CapabilitySourceStandardMIB ||
		metrics[proto.CapabilityMetricToner].Source != proto.CapabilitySourceStandardMIB {
		t.Fatalf("IPP identity mislabeled SNMP measurements: %+v", metrics)
	}
}

func TestIPPIdentityProofSurvivesBrokenIPPTelemetryWhenSNMPMeasurementWorks(t *testing.T) {
	a := newTestAgent(t)
	d := &device{
		serial: "IPP-IDENTITY-SNMP-COUNTER", host: "192.0.2.73", manufacturer: "Example",
		identitySource: discovery.IdentitySourceIPP, snmpAvailable: true,
	}
	a.ippQueryFn = nil
	a.ippTargetDiscoverFn = func(context.Context, printeripp.Target) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: d.serial}, nil
	}
	a.ippTargetCounterFn = func(context.Context, printeripp.Target, string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{}, errors.New("malformed IPP counter attribute")
	}
	a.dialFn = func(*device) (snmp.Session, error) {
		return &tierFakeSession{lifeCount: 654}, nil
	}

	if answered := a.pollCountersFor(context.Background(), []*device{d}, true); len(answered) != 1 {
		t.Fatalf("SNMP counter was suppressed by unrelated IPP telemetry failure: %v", answered)
	}
	batch := batchOfKind(t, queuedBatches(t, a), proto.KindCounters)
	if len(batch.Counters) != 1 || batch.Counters[0].Total == nil || *batch.Counters[0].Total != 654 {
		t.Fatalf("counter batch = %+v", batch.Counters)
	}
}

func batchOfKind(t *testing.T, batches []proto.TelemetryBatch, kind string) proto.TelemetryBatch {
	t.Helper()
	for _, batch := range batches {
		if batch.Kind == kind {
			return batch
		}
	}
	t.Fatalf("no %s batch in %+v", kind, batches)
	return proto.TelemetryBatch{}
}

func TestIPPSuppliesReplaceLevellessSNMPToner(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) { return &levellessTonerSession{serial: "SER-CANON"}, nil }
	pct := int16(55)
	a.ippQueryFn = func(_ context.Context, _, serial string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: serial, Supplies: []printeripp.Supply{{
			Name: "black toner", Class: "toner", Color: "black", Pct: &pct, Status: "ok",
		}}}, nil
	}
	d := &device{serial: "SER-CANON", host: "192.0.2.40", manufacturer: "Canon"}

	if answered := a.pollSuppliesFor(context.Background(), []*device{d}, true); len(answered) != 1 {
		t.Fatalf("pollSuppliesFor() answered = %v", answered)
	}
	batches := queuedBatches(t, a)
	supplies := batchOfKind(t, batches, proto.KindSupplies).Supplies
	if len(supplies) != 1 || supplies[0].LevelPct == nil || *supplies[0].LevelPct != 55 {
		t.Fatalf("levelless SNMP toner was queued instead of the IPP level: %+v", supplies)
	}
	if capability := batchOfKind(t, batches, proto.KindCapabilities).Capabilities[0]; capability.Source != proto.CapabilitySourceIPP {
		t.Fatalf("capability = %+v, want IPP source", capability)
	}
}

func TestLevellessSNMPTonerIsKeptWhenIPPKnowsNoMore(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) { return &levellessTonerSession{serial: "SER-CANON-2"}, nil }
	a.ippQueryFn = func(_ context.Context, _, serial string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: serial, Supplies: []printeripp.Supply{{
			Name: "black toner", Class: "toner", Color: "black", Status: "unknown",
		}}}, nil
	}
	d := &device{serial: "SER-CANON-2", host: "192.0.2.41", manufacturer: "Canon"}

	if answered := a.pollSuppliesFor(context.Background(), []*device{d}, true); len(answered) != 1 {
		t.Fatalf("pollSuppliesFor() answered = %v", answered)
	}
	batches := queuedBatches(t, a)
	supplies := batchOfKind(t, batches, proto.KindSupplies).Supplies
	if len(supplies) != 1 || supplies[0].SupplyName != "Canon Cartridge" || supplies[0].Status != "unknown" {
		t.Fatalf("SNMP snapshot was not kept: %+v", supplies)
	}
	if capability := batchOfKind(t, batches, proto.KindCapabilities).Capabilities[0]; capability.Source == proto.CapabilitySourceIPP {
		t.Fatalf("capability = %+v, want the SNMP source", capability)
	}
}

type levellessTonerSession struct {
	serial string
}

func (session *levellessTonerSession) Get(oids []string) ([]snmp.PDU, error) {
	return serialOnly(session.serial).Get(oids)
}

func (session *levellessTonerSession) Walk(root string) ([]snmp.PDU, error) {
	if root != "1.3.6.1.2.1.43.11.1.1" {
		return nil, nil
	}
	return []snmp.PDU{
		snmp.StrPDU(snmp.ColSuppliesDescription+".1.1", "Canon Cartridge"),
		snmp.IntPDU(snmp.ColSuppliesType+".1.1", 3),
		snmp.IntPDU(snmp.ColSuppliesLevel+".1.1", -2),
		snmp.IntPDU(snmp.ColSuppliesMaxCapacity+".1.1", 100),
		snmp.IntPDU(snmp.ColSuppliesSupplyUnit+".1.1", 19),
	}, nil
}

func (session *levellessTonerSession) Close() error { return nil }
