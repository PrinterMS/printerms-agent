package agent

import (
	"context"
	"strconv"
	"testing"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const (
	testXeroxValueCol = "1.3.6.1.4.1.253.8.53.13.2.1.6"
	testXeroxLabelCol = "1.3.6.1.4.1.253.8.53.13.2.1.8"
	testIPPCounter    = int64(777777)
	testSelSerial     = "SEL-1"
)

type xeroxLabel struct {
	label string
	value int64
}

var (
	blackSubsets = []xeroxLabel{{"Black Copied Impressions", 2500}, {"Black Printed Impressions", 6500}}
	colorSubsets = []xeroxLabel{{"Color Copied Impressions", 700}, {"Color Printed Impressions", 3300}}
)

func counterMIB(total, unit int64, cells ...snmp.PDU) map[string]snmp.PDU {
	mib := map[string]snmp.PDU{
		snmp.OIDPrtGeneralSerialNumber: snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, testSelSerial),
	}
	if total > 0 {
		mib[snmp.OIDPrtMarkerLifeCount] = snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, total)
	}
	if unit > 0 {
		mib[snmp.OIDPrtMarkerCounterUnit] = snmp.IntPDU(snmp.OIDPrtMarkerCounterUnit, unit)
	}
	for _, cell := range cells {
		mib[cell.OID] = cell
	}
	return mib
}

func xeroxCells(groups ...[]xeroxLabel) []snmp.PDU {
	var cells []snmp.PDU
	row := 0
	for _, group := range groups {
		for _, l := range group {
			row++
			suffix := ".8.20." + strconv.Itoa(row)
			cells = append(cells, snmp.StrPDU(testXeroxLabelCol+suffix, l.label), snmp.IntPDU(testXeroxValueCol+suffix, l.value))
		}
	}
	return cells
}

func ricohTypeCells(rows ...[2]int64) []snmp.PDU {
	var cells []snmp.PDU
	for i, row := range rows {
		suffix := "." + strconv.Itoa(i+1)
		cells = append(cells, snmp.IntPDU(testRicohCounterTypeCol+suffix, row[0]),
			snmp.IntPDU(testRicohCounterValueCol+suffix, row[1]))
	}
	return cells
}

func pollSelection(t *testing.T, a *Agent, d *device, mib map[string]snmp.PDU) ([]proto.CounterReading, bool) {
	t.Helper()
	asked := false
	a.dialFn = func(*device) (snmp.Session, error) { return mapSession(mib), nil }
	a.ippTargetCounterFn = func(context.Context, printeripp.Target, string) (printeripp.Snapshot, error) {
		asked = true
		value := testIPPCounter
		return printeripp.Snapshot{Serial: testSelSerial, Counter: &value}, nil
	}
	d.serial, d.host = testSelSerial, "192.0.2.90"
	a.devices[d.serial] = d
	a.pollCountersFor(context.Background(), []*device{d}, true)
	var readings []proto.CounterReading
	for _, batch := range batchesOfKind(t, a, proto.KindCounters) {
		readings = append(readings, batch.Counters...)
	}
	return readings, asked
}

func TestWithheldSplitNeverBillsATotalInItsPlace(t *testing.T) {
	tests := []struct {
		name        string
		total, unit int64
		rows        [][]xeroxLabel
		wantUpload  bool
	}{
		{"impressions total", 9000, 7, [][]xeroxLabel{blackSubsets}, true},
		{"sheets total, IPP available", 6100, 8, [][]xeroxLabel{blackSubsets}, true},
		{"total without unit, IPP available", 9000, 0, [][]xeroxLabel{blackSubsets}, true},
		{"ambiguous color", 8100, 8, [][]xeroxLabel{{{"Black Impressions", 9000}}, colorSubsets}, true},
		{"no total at all", 0, 0, [][]xeroxLabel{blackSubsets}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := newTestAgent(t)
			mib := counterMIB(tt.total, tt.unit, xeroxCells(tt.rows...)...)

			readings, askedIPP := pollSelection(t, a, &device{manufacturer: "Xerox"}, mib)

			if askedIPP {
				t.Error("IPP was asked to replace a withheld split")
			}
			if !tt.wantUpload {
				if len(readings) != 0 {
					t.Fatalf("readings = %+v, want none", readings)
				}
				return
			}
			if len(readings) != 1 {
				t.Fatalf("readings = %d, want 1", len(readings))
			}
			r := readings[0]
			if r.Mono != nil || r.Color != nil || !r.HasSplit || r.TotalIsMono || r.Total == nil || *r.Total != tt.total {
				t.Fatalf("reading = %+v, want the total as an unbillable split", r)
			}
			if err := (&proto.TelemetryBatch{
				Kind: proto.KindCounters, BatchID: "b", CapturedAt: r.CapturedAt, Counters: readings,
			}).Validate(); err != nil {
				t.Fatalf("withheld reading fails the wire validation: %v", err)
			}
		})
	}
}

func TestExactXeroxRowsReachTheReading(t *testing.T) {
	a := newTestAgent(t)
	mib := counterMIB(8100, 8, xeroxCells(
		[]xeroxLabel{{"Black Impressions", 9000}}, blackSubsets, []xeroxLabel{{"Color Impressions", 4000}}, colorSubsets,
	)...)

	readings, _ := pollSelection(t, a, &device{manufacturer: "Xerox"}, mib)

	if len(readings) != 1 {
		t.Fatalf("readings = %d, want 1", len(readings))
	}
	r := readings[0]
	if r.Mono == nil || *r.Mono != 9000 || r.Color == nil || *r.Color != 4000 || !r.HasSplit {
		t.Fatalf("reading = %+v, want 9000/4000", r)
	}
}

func TestCompiledMonochromeTotalWithAmbiguousRows(t *testing.T) {
	tests := []struct {
		name     string
		rows     [][2]int64
		wantMono int64
	}{
		{"ambiguous mono", [][2]int64{{609, 15129}, {609, 40}}, 15137},
		{"ambiguous color is color evidence", [][2]int64{{609, 15000}, {608, 137}, {608, 12}}, 0},
		{"color beside ambiguous mono is color evidence", [][2]int64{{609, 15000}, {609, 40}, {608, 137}}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := newTestAgent(t)
			d := &device{manufacturer: "Ricoh", model: "RICOH IM 550", sysObjectID: "1.3.6.1.4.1.367.1.1"}
			mib := counterMIB(15137, 8, ricohTypeCells(tt.rows...)...)

			readings, _ := pollSelection(t, a, d, mib)

			if len(readings) != 1 {
				t.Fatalf("readings = %d, want 1", len(readings))
			}
			r := readings[0]
			if tt.wantMono == 0 {
				if r.Mono != nil || !r.HasSplit {
					t.Fatalf("reading = %+v, want a withheld split", r)
				}
			} else if r.Mono == nil || *r.Mono != tt.wantMono || r.HasSplit {
				t.Fatalf("reading = %+v, want the certified total", r)
			}
		})
	}
}

func TestSignedMonochromeTotalWithAmbiguousRows(t *testing.T) {
	tests := []struct {
		name          string
		total, unit   int64
		rows          [][]xeroxLabel
		wantTotalMono bool
		wantUpload    bool
	}{
		{"ambiguous mono keeps the certified total", 9000, 7, [][]xeroxLabel{blackSubsets}, true, true},
		{"ambiguous color contradicts the certification", 9000, 7, [][]xeroxLabel{colorSubsets}, false, true},
		{"unitless total is not promoted", 9000, 0, [][]xeroxLabel{blackSubsets}, false, true},
		{"withheld pack total is not replaced by IPP", 0, 0,
			[][]xeroxLabel{{{"Total Large Impressions", 300}, {"Total Printed Impressions", 800}}}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := newTestAgent(t)
			a.modelDefinitions = installedAgentTestStore(t, time.Now().UTC(), "sel-v1", []modeldefs.Definition{{
				ID: "xerox-mono-5000", Priority: 10, Manufacturer: "Xerox", ModelPattern: `^Mono 5000$`,
				SysObjectIDPrefix: "1.3.6.1.4.1.253", CounterStrategy: "builtin:xerox", TotalIsMono: true,
				TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
			}})
			d := &device{manufacturer: "Xerox", model: "Mono 5000", sysObjectID: "1.3.6.1.4.1.253.8.62.1"}
			mib := counterMIB(tt.total, tt.unit, xeroxCells(tt.rows...)...)

			readings, askedIPP := pollSelection(t, a, d, mib)

			if askedIPP {
				t.Error("IPP was asked to replace a withheld meter")
			}
			if (len(readings) == 1) != tt.wantUpload {
				t.Fatalf("readings = %+v, want upload %t", readings, tt.wantUpload)
			}
			if tt.wantUpload && (readings[0].TotalIsMono != tt.wantTotalMono || readings[0].Mono != nil) {
				t.Fatalf("reading = %+v, want total_is_mono %t", readings[0], tt.wantTotalMono)
			}
		})
	}
}

func TestCounterRuleCarriesTheSelectionRevision(t *testing.T) {
	tests := []struct {
		manufacturer, want string
	}{
		{"Xerox", "builtin:builtin:auto:mono=false:sel=2"},
		{"Ricoh", "builtin:builtin:auto:mono=false:sel=3"},
		{"Lexmark", "builtin:builtin:auto:mono=false:sel=2"},
		{"Sharp", "builtin:builtin:auto:mono=false:sel=2"},
		{"Canon", "builtin:builtin:auto:mono=false:sel=1"},
		{"Konica Minolta", "builtin:builtin:auto:mono=false:sel=1"},
		{"Brother", "builtin:builtin:auto:mono=false:sel=1"},
		{"Pantum", "builtin:builtin:auto:mono=false"},
		{"HP", "builtin:builtin:auto:mono=false"},
		{"Kyocera", "builtin:builtin:auto:mono=false"},
		{"", "builtin:builtin:auto:mono=false"},
	}
	for _, tt := range tests {
		a := newTestAgent(t)
		plan := a.collectorPlanFor(&device{manufacturer: tt.manufacturer})
		if got := plan.counterRule(); got != tt.want {
			t.Errorf("%q counter rule = %q, want %q", tt.manufacturer, got, tt.want)
		}
	}
}

func TestSignedCounterRuleCarriesTheSelectionRevisionOnlyForAffectedPacks(t *testing.T) {
	a := newTestAgent(t)
	definition := func(id, manufacturer, strategy string) modeldefs.Definition {
		return modeldefs.Definition{
			ID: id, Priority: 10, Manufacturer: manufacturer, ModelPattern: `^M$`,
			CounterStrategy: strategy, TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
		}
	}
	a.modelDefinitions = installedAgentTestStore(t, time.Now().UTC(), "sel-v1", []modeldefs.Definition{
		definition("kyocera-m", "Kyocera", "builtin:kyocera"),
		definition("xerox-m", "Xerox", "builtin:xerox"),
	})

	kyocera := a.collectorPlanFor(&device{manufacturer: "Kyocera", model: "M"})
	xerox := a.collectorPlanFor(&device{manufacturer: "Xerox", model: "M"})
	before := xerox
	before.selectionRev = 0

	if got := kyocera.counterRule(); got != "rule:kyocera-m:707acd5af8c8" {
		t.Errorf("unaffected signed rule changed to %q; the server would see a new interpretation", got)
	}
	if xerox.selectionRev == 0 || xerox.counterRule() == before.counterRule() {
		t.Errorf("affected signed rule %q does not carry the revision", xerox.counterRule())
	}
}
