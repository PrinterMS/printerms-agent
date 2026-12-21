package agent

import (
	"errors"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestWithheldSplitIsAvailableOnlyWhereACertifiedTotalBills(t *testing.T) {
	const total = int64(15137)

	tables := []struct {
		name          string
		rows          [][2]int64
		colorObserved bool
	}{
		{"mono withheld", [][2]int64{{609, 15129}, {609, 40}}, false},
		{"color withheld", [][2]int64{{609, 15000}, {608, 137}, {608, 12}}, true},
		{"both withheld", [][2]int64{{609, 15129}, {609, 40}, {608, 137}, {608, 12}}, true},
		{"mono withheld beside a color meter", [][2]int64{{609, 15129}, {609, 40}, {608, 137}}, true},
		{"mono withheld beside a zero color meter", [][2]int64{{609, 15129}, {609, 40}, {608, 0}}, true},
	}
	totals := []struct {
		name        string
		total, unit int64
	}{
		{"impressions", total, 7},
		{"sheets", total, 8},
		{"no unit", total, 0},
		{"no total", 0, 0},
	}
	certifications := []struct {
		name   string
		model  string
		signed bool
		covers func(total, unit int64) bool
	}{
		{"uncertified", "RICOH MP 301", false, func(int64, int64) bool { return false }},
		{"compiled certification", "RICOH IM 550", false, func(total, _ int64) bool { return total > 0 }},
		{"signed certification", "Mono 5000", true, func(total, unit int64) bool { return total > 0 && unit == 7 }},
	}

	for _, certification := range certifications {
		for _, table := range tables {
			for _, tc := range totals {
				t.Run(certification.name+"/"+table.name+"/"+tc.name, func(t *testing.T) {
					a := newTestAgent(t)
					if certification.signed {
						a.modelDefinitions = installedAgentTestStore(t, time.Now().UTC(), "cap-v1", []modeldefs.Definition{{
							ID: "ricoh-mono-5000", Priority: 10, Manufacturer: "Ricoh", ModelPattern: `^Mono 5000$`,
							SysObjectIDPrefix: "1.3.6.1.4.1.367", CounterStrategy: "builtin:ricoh", TotalIsMono: true,
							TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
						}})
					}
					d := &device{manufacturer: "Ricoh", model: certification.model, sysObjectID: "1.3.6.1.4.1.367.1.1"}
					mib := counterMIB(tc.total, tc.unit, ricohTypeCells(table.rows...)...)
					wantCovered := !table.colorObserved && certification.covers(tc.total, tc.unit)

					readings, _ := pollSelection(t, a, d, mib)

					batches := batchesOfKind(t, a, proto.KindCapabilities)
					if len(batches) != 1 || len(batches[0].Capabilities) != 1 {
						t.Fatalf("capability batches = %+v, want one counter capability", batches)
					}
					for _, batch := range queuedBatches(t, a) {
						if err := batch.Validate(); err != nil {
							t.Fatalf("%s batch fails the wire validation: %v", batch.Kind, err)
						}
					}
					got := batches[0].Capabilities[0]
					wantState, wantReason := proto.CapabilityStateUnavailable, proto.CapabilityReasonNoUsableValue
					if wantCovered {
						wantState, wantReason = proto.CapabilityStateAvailable, proto.CapabilityReasonAvailable
					}
					if got.Metric != proto.CapabilityMetricCounter || got.State != wantState || got.Reason != wantReason {
						t.Errorf("capability = %s/%s, want %s/%s", got.State, got.Reason, wantState, wantReason)
					}
					if !wantCovered && got.Source != proto.CapabilitySourceNone {
						t.Errorf("source = %s, want none: no source gave a usable value", got.Source)
					}
					if wantCovered && got.Source != proto.CapabilitySourceStandardMIB {
						t.Errorf("source = %s, want the standard total that bills", got.Source)
					}
					billed := len(readings) == 1 && (readings[0].Mono != nil || readings[0].TotalIsMono)
					if billed != wantCovered {
						t.Errorf("billed = %t, want %t: the capability must match the reading", billed, wantCovered)
					}
				})
			}
		}
	}
}

func TestWithheldSplitWithAFailedStandardReadHasNoUsableValue(t *testing.T) {
	vendor := snmp.VendorCounters{SplitWithheld: true}

	got := counterCapability(&device{serial: testSelSerial}, snmp.Counters{}, errors.New("timeout"),
		vendor, true, nil, "", false, time.Now().UTC())

	if got.State != proto.CapabilityStateUnavailable || got.Reason != proto.CapabilityReasonNoUsableValue {
		t.Fatalf("capability = %s/%s, want unavailable/no_usable_value", got.State, got.Reason)
	}
}
