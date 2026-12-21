package agent

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestPollingEmitsCapabilityEvidenceForAllProductSignals(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "S1", host: "192.0.2.10"}
	fake := &tierFakeSession{serial: d.serial, printerStatus: 3, lifeCount: 100, tonerLevel: 64}
	a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }

	a.pollCountersFor(context.Background(), []*device{d}, true)
	a.pollSuppliesFor(context.Background(), []*device{d}, true)
	a.pollStatusFor(context.Background(), []*device{d}, true)

	metrics := map[string]proto.CapabilityReading{}
	for _, batch := range batchesOfKind(t, a, proto.KindCapabilities) {
		for _, reading := range batch.Capabilities {
			metrics[reading.Metric] = reading
		}
	}
	for _, metric := range []string{proto.CapabilityMetricCounter, proto.CapabilityMetricToner, proto.CapabilityMetricErrors} {
		if _, ok := metrics[metric]; !ok {
			t.Fatalf("polling did not emit %s capability: %+v", metric, metrics)
		}
	}
	if metrics[proto.CapabilityMetricCounter].State != proto.CapabilityStateAvailable {
		t.Fatalf("counter capability = %+v", metrics[proto.CapabilityMetricCounter])
	}
	if metrics[proto.CapabilityMetricToner].State != proto.CapabilityStateAvailable {
		t.Fatalf("toner capability = %+v", metrics[proto.CapabilityMetricToner])
	}
	if metrics[proto.CapabilityMetricErrors].Reason != proto.CapabilityReasonCodeNotObserved {
		t.Fatalf("idle error-code capability = %+v", metrics[proto.CapabilityMetricErrors])
	}
}

func TestCounterCapabilityDistinguishesSourceAndMissingData(t *testing.T) {
	d := &device{serial: "S1", manufacturer: "HP"}
	now := time.Now()
	total, mono := int64(100), int64(80)

	standardBaseline := snmp.Counters{Total: &total, TotalUnit: proto.CounterUnitImpressions}
	standard := counterCapability(d, standardBaseline, nil, snmp.VendorCounters{}, false, &total, proto.CounterUnitImpressions, false, now)
	if standard.State != proto.CapabilityStateAvailable || standard.Source != proto.CapabilitySourceStandardMIB {
		t.Fatalf("standard capability = %+v", standard)
	}

	combined := counterCapability(d, standardBaseline, nil, snmp.VendorCounters{Mono: &mono}, true, &total, proto.CounterUnitImpressions, false, now)
	if combined.State != proto.CapabilityStateAvailable || combined.Source != proto.CapabilitySourceStandardAndVendor {
		t.Fatalf("combined capability = %+v", combined)
	}

	partial := counterCapability(d, snmp.Counters{}, nil, snmp.VendorCounters{Mono: &mono}, true, nil, "", false, now)
	if partial.State != proto.CapabilityStatePartial || partial.Reason != proto.CapabilityReasonSplitOnly {
		t.Fatalf("split-only capability = %+v", partial)
	}

	sheets := counterCapability(d, snmp.Counters{Total: &total, TotalUnit: proto.CounterUnitSheets}, nil, snmp.VendorCounters{}, false, &total, proto.CounterUnitSheets, false, now)
	if sheets.State != proto.CapabilityStatePartial || sheets.Reason != proto.CapabilityReasonCounterUnitSheets {
		t.Fatalf("sheet-unit capability = %+v", sheets)
	}
	certifiedSheets := counterCapability(d, snmp.Counters{Total: &total, TotalUnit: proto.CounterUnitSheets}, nil, snmp.VendorCounters{Mono: &mono}, true, &total, proto.CounterUnitSheets, true, now)
	if certifiedSheets.State != proto.CapabilityStateAvailable || certifiedSheets.Reason != proto.CapabilityReasonAvailable {
		t.Fatalf("certified monochrome sheet-unit capability = %+v", certifiedSheets)
	}
	unknownUnit := counterCapability(d, snmp.Counters{Total: &total}, nil, snmp.VendorCounters{}, false, &total, "", false, now)
	if unknownUnit.State != proto.CapabilityStatePartial || unknownUnit.Reason != proto.CapabilityReasonCounterUnitUnknown {
		t.Fatalf("unknown-unit capability = %+v", unknownUnit)
	}

	failed := counterCapability(d, snmp.Counters{}, errors.New("timeout"), snmp.VendorCounters{}, false, nil, "", false, now)
	if failed.State != proto.CapabilityStateError || failed.Reason != proto.CapabilityReasonCollectionError {
		t.Fatalf("failed capability = %+v", failed)
	}
}

func TestSelectCounterTotalPreservesLiveUnitAndRequiresCertificationForVendorTotal(t *testing.T) {
	standardTotal, vendorTotal, mono := int64(500), int64(900), int64(700)

	selection := selectCounterTotal(
		snmp.Counters{Total: &standardTotal, TotalUnit: proto.CounterUnitSheets, TotalWrapBits: 32},
		snmp.VendorCounters{Total: &vendorTotal}, true, false,
	)
	if selection.total != &standardTotal || selection.unit != proto.CounterUnitSheets || selection.wrapBits != 32 {
		t.Fatalf("live standard counter was overridden: %+v", selection)
	}

	selection = selectCounterTotal(snmp.Counters{}, snmp.VendorCounters{Total: &vendorTotal}, true, false)
	if selection.total != &vendorTotal || selection.unit != "" || selection.wrapBits != 0 {
		t.Fatalf("uncertified vendor total = %+v, want raw unknown-unit total", selection)
	}

	selection = selectCounterTotal(snmp.Counters{}, snmp.VendorCounters{Total: &vendorTotal}, true, true)
	if selection.total != &vendorTotal || selection.unit != proto.CounterUnitImpressions || selection.wrapBits != 0 {
		t.Fatalf("certified mono vendor total = %+v, want impressions", selection)
	}

	selection = selectCounterTotal(snmp.Counters{}, snmp.VendorCounters{Total: &vendorTotal, Mono: &mono}, true, true)
	if selection.total != &vendorTotal || selection.unit != "" || selection.wrapBits != 0 {
		t.Fatalf("live split must defeat total certification: %+v", selection)
	}
}

func TestSelectCounterTotalReplacesZeroStandardOnlyForMarkerLifePacks(t *testing.T) {
	zero, vendorTotal, vendorZero := int64(0), int64(4313), int64(0)
	standardZero := snmp.Counters{Total: &zero, TotalUnit: proto.CounterUnitImpressions, TotalWrapBits: 32}

	selection := selectCounterTotal(standardZero, snmp.VendorCounters{Total: &vendorTotal, TotalIsMarkerLife: true}, true, false)
	if selection.total != &vendorTotal || selection.unit != proto.CounterUnitImpressions || selection.wrapBits != 0 {
		t.Fatalf("marker-life pack over a zero standard total = %+v", selection)
	}

	selection = selectCounterTotal(standardZero, snmp.VendorCounters{Total: &vendorZero, TotalIsMarkerLife: true}, true, false)
	if selection.total == nil || *selection.total != 0 || selection.unit != proto.CounterUnitImpressions {
		t.Fatalf("a new printer whose engine counter is also zero = %+v", selection)
	}

	selection = selectCounterTotal(standardZero, snmp.VendorCounters{TotalIsMarkerLife: true}, true, false)
	if selection.total != nil || selection.unit != "" {
		t.Fatalf("a missed private read must not upload the standard zero: %+v", selection)
	}

	selection = selectCounterTotal(standardZero, snmp.VendorCounters{Total: &vendorTotal}, true, false)
	if selection.total != &zero || selection.wrapBits != 32 {
		t.Fatalf("other packs keep the live standard total: %+v", selection)
	}

	standard := int64(500)
	selection = selectCounterTotal(
		snmp.Counters{Total: &standard, TotalUnit: proto.CounterUnitImpressions},
		snmp.VendorCounters{Total: &vendorTotal, TotalIsMarkerLife: true}, true, false,
	)
	if selection.total != &standard {
		t.Fatalf("a non-zero standard total stays authoritative: %+v", selection)
	}
}

func TestTonerCapabilityRequiresAUsableTonerSignal(t *testing.T) {
	d := &device{serial: "S1"}
	now := time.Now()
	pct := int16(64)

	available := tonerCapability(d, []snmp.Supply{{Class: "toner", Color: "black", Pct: &pct, Status: "ok"}},
		snmp.SupplySourceVendor, nil, now)
	if available.State != proto.CapabilityStateAvailable || available.Source != proto.CapabilitySourceVendorMIB {
		t.Fatalf("percentage capability = %+v", available)
	}

	qualitative := tonerCapability(d, []snmp.Supply{{Class: "toner", Color: "black", Status: "some"}},
		snmp.SupplySourceStandard, nil, now)
	if qualitative.State != proto.CapabilityStatePartial || qualitative.Reason != proto.CapabilityReasonQualitativeOnly {
		t.Fatalf("qualitative capability = %+v", qualitative)
	}

	ambiguous := tonerCapability(d, []snmp.Supply{{Class: "toner", Color: "", Pct: &pct, Status: "ok"}},
		snmp.SupplySourceStandard, nil, now)
	if ambiguous.State != proto.CapabilityStatePartial || ambiguous.Reason != proto.CapabilityReasonTonerIdentityAmbiguous {
		t.Fatalf("ambiguous toner identity capability = %+v", ambiguous)
	}

	duplicate := tonerCapability(d, []snmp.Supply{
		{Description: "Black A", Class: "toner", Color: "black", Pct: &pct, Status: "ok"},
		{Description: "Black B", Class: "toner", Color: "black", Pct: &pct, Status: "ok"},
	}, snmp.SupplySourceStandard, nil, now)
	if duplicate.State != proto.CapabilityStateAvailable || duplicate.Reason != proto.CapabilityReasonAvailable {
		t.Fatalf("duplicate toner identity capability = %+v", duplicate)
	}
	ambiguousDuplicate := tonerCapability(d, []snmp.Supply{
		{Description: "Black", Class: "toner", Color: "black", Pct: &pct, Status: "ok"},
		{Description: "Black", Class: "toner", Color: "black", Pct: &pct, Status: "ok"},
	}, snmp.SupplySourceStandard, nil, now)
	if ambiguousDuplicate.State != proto.CapabilityStatePartial || ambiguousDuplicate.Reason != proto.CapabilityReasonTonerIdentityAmbiguous {
		t.Fatalf("ambiguous duplicate capability = %+v", ambiguousDuplicate)
	}

	noToner := tonerCapability(d, []snmp.Supply{{Class: "drum", Pct: &pct}},
		snmp.SupplySourceStandardFallback, nil, now)
	if noToner.State != proto.CapabilityStateUnavailable || noToner.Source != proto.CapabilitySourceStandardFallback {
		t.Fatalf("no-toner capability = %+v", noToner)
	}

	contradiction := tonerCapability(d, nil, snmp.SupplySourceStandard,
		fmt.Errorf("%w: toner rows", snmp.ErrTonerColorContradiction), now)
	if contradiction.State != proto.CapabilityStatePartial || contradiction.Reason != proto.CapabilityReasonTonerIdentityAmbiguous {
		t.Fatalf("color-contradiction capability = %+v, want partial/toner_identity_ambiguous", contradiction)
	}

	transport := tonerCapability(d, nil, snmp.SupplySourceStandard, errors.New("timeout"), now)
	if transport.State != proto.CapabilityStateError || transport.Reason != proto.CapabilityReasonCollectionError {
		t.Fatalf("transport-failure capability = %+v", transport)
	}
}

func TestErrorCapabilityDistinguishesCodeAndBitChannels(t *testing.T) {
	d := &device{serial: "S1"}
	now := time.Now()

	combined := errorCapability(d, snmp.Status{
		DetectedErrorStateAvailable: true, AlertsAvailable: true, AlertsOK: true,
		Alerts: []snmp.Alert{{Code: 503, Description: "C6000"}},
	}, nil, now)
	if combined.State != proto.CapabilityStateAvailable || combined.Source != proto.CapabilitySourceCombined {
		t.Fatalf("combined error capability = %+v", combined)
	}

	truncated := errorCapability(d, snmp.Status{
		DetectedErrorStateAvailable: true, AlertsAvailable: true, AlertsOK: false,
	}, nil, now)
	if truncated.State != proto.CapabilityStatePartial || truncated.Reason != proto.CapabilityReasonAlertTableTruncated {
		t.Fatalf("truncated error capability = %+v", truncated)
	}

	bitsOnly := errorCapability(d, snmp.Status{DetectedErrorStateAvailable: true}, nil, now)
	if bitsOnly.State != proto.CapabilityStatePartial || bitsOnly.Reason != proto.CapabilityReasonAlertTableUnavailable {
		t.Fatalf("bit-only error capability = %+v", bitsOnly)
	}

	idle := errorCapability(d, snmp.Status{
		DetectedErrorStateAvailable: true, AlertsAvailable: true, AlertsOK: true,
	}, nil, now)
	if idle.State != proto.CapabilityStatePartial || idle.Reason != proto.CapabilityReasonCodeNotObserved {
		t.Fatalf("idle printer overstated error-code coverage: %+v", idle)
	}

	vendor := errorCapability(d, snmp.Status{
		VendorErrorsAvailable: true, ConsoleText: "SC542",
	}, nil, now)
	if vendor.State != proto.CapabilityStateAvailable || vendor.Source != proto.CapabilitySourceVendorMIB {
		t.Fatalf("vendor error capability = %+v", vendor)
	}
}

func TestErrorCapabilityWithIPPAttributesTheActualSource(t *testing.T) {
	d := &device{serial: "S1"}
	now := time.Now()
	tests := []struct {
		name     string
		status   snmp.Status
		snapshot printeripp.Snapshot
		want     string
	}{
		{
			name: "host resources only", status: snmp.Status{DetectedErrorStateAvailable: true},
			want: proto.CapabilitySourceHostResources,
		},
		{
			name: "printer mib only", status: snmp.Status{AlertsAvailable: true, AlertsOK: true},
			want: proto.CapabilitySourcePrinterMIB,
		},
		{
			name: "vendor only", status: snmp.Status{VendorErrorsAvailable: true},
			want: proto.CapabilitySourceVendorMIB,
		},
		{
			name: "ipp only", snapshot: printeripp.Snapshot{ReasonsComplete: true},
			want: proto.CapabilitySourceIPP,
		},
		{
			name: "combined", status: snmp.Status{DetectedErrorStateAvailable: true},
			snapshot: printeripp.Snapshot{ReasonsComplete: true}, want: proto.CapabilitySourceCombined,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := errorCapabilityWithIPP(d, tc.status, nil, true, tc.snapshot, now)
			if got.Source != tc.want {
				t.Fatalf("source = %q, want %q; reading = %+v", got.Source, tc.want, got)
			}
		})
	}
}

func TestCapabilitySuppressionCommitsOnlyAfterDurableEnqueue(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "S1"}
	reading := newCapabilityReading(
		d, proto.CapabilityMetricCounter, proto.CapabilityStateAvailable,
		proto.CapabilitySourceStandardMIB, proto.CapabilityReasonAvailable, time.Now(),
	)
	d.stateMu.Lock()
	observation, ok := pendingCapabilityLocked(d, reading)
	d.stateMu.Unlock()
	if !ok {
		t.Fatal("first capability observation was suppressed")
	}

	a.enqueueCapabilities([]capabilityObservation{observation})
	if got := batchesOfKind(t, a, proto.KindCapabilities); len(got) != 1 {
		t.Fatalf("capability batches = %d, want 1", len(got))
	}
	d.stateMu.Lock()
	_, ok = pendingCapabilityLocked(d, reading)
	d.stateMu.Unlock()
	if ok {
		t.Fatal("unchanged capability was not suppressed after durable enqueue")
	}

	d.stateMu.Lock()
	d.lastCapabilitySent[reading.Metric] = time.Now().Add(-capabilityResendInterval - time.Minute)
	_, ok = pendingCapabilityLocked(d, reading)
	d.stateMu.Unlock()
	if !ok {
		t.Fatal("capability keepalive did not become due")
	}
}

func TestCapabilityEnqueueFailureDoesNotCommitSuppression(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "S1"}
	reading := newCapabilityReading(
		d, proto.CapabilityMetricToner, proto.CapabilityStateUnavailable,
		proto.CapabilitySourceStandardMIB, proto.CapabilityReasonNoUsableValue, time.Now(),
	)
	d.stateMu.Lock()
	observation, _ := pendingCapabilityLocked(d, reading)
	d.stateMu.Unlock()
	if err := a.queue.Close(); err != nil {
		t.Fatalf("close queue: %v", err)
	}
	a.enqueueCapabilities([]capabilityObservation{observation})

	d.stateMu.Lock()
	_, stillDue := pendingCapabilityLocked(d, reading)
	d.stateMu.Unlock()
	if !stillDue {
		t.Fatal("failed enqueue committed capability suppression state")
	}
}

func TestCompleteCanonicalTonerIdentity(t *testing.T) {
	toner := func(color, name string) tonerIdentity { return tonerIdentity{class: "toner", color: color, name: name} }
	cases := []struct {
		name       string
		identities []tonerIdentity
		want       bool
	}{
		{"no rows", nil, false},
		{"only non-toner rows", []tonerIdentity{{class: "drum", color: "black", name: "Drum"}}, false},
		{"black only", []tonerIdentity{toner("black", "Black")}, true},
		{"black abbreviation", []tonerIdentity{toner(" K ", "Black")}, true},
		{"two black cartridges", []tonerIdentity{toner("black", "Black 1"), toner("k", "Black 2")}, true},
		{"kcmy full names", []tonerIdentity{toner("Black", "K"), toner("Cyan", "C"), toner("Magenta", "M"), toner("Yellow", "Y")}, true},
		{"kcmy abbreviations", []tonerIdentity{toner("k", "K"), toner("c", "C"), toner("m", "M"), toner("y", "Y")}, true},
		{"kcmy with a waste box", []tonerIdentity{toner("k", "K"), toner("c", "C"), toner("m", "M"), toner("y", "Y"), {class: "wasteToner", color: "other", name: "Waste"}}, true},
		{"missing yellow", []tonerIdentity{toner("k", "K"), toner("c", "C"), toner("m", "M")}, false},
		{"cyan only", []tonerIdentity{toner("cyan", "C")}, false},
		{"unknown color", []tonerIdentity{toner("black", "K"), toner("red", "R")}, false},
		{"empty color", []tonerIdentity{toner("", "Toner")}, false},
		{"duplicate identity", []tonerIdentity{toner("black", "Black"), toner("k", " black ")}, false},
		{"duplicate in kcmy", []tonerIdentity{toner("k", "K"), toner("c", "C"), toner("m", "M"), toner("y", "Y"), toner("yellow", "y")}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := completeCanonicalTonerIdentity(tc.identities); got != tc.want {
				t.Fatalf("completeCanonicalTonerIdentity = %v, want %v", got, tc.want)
			}
		})
	}
}
