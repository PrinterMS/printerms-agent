package agent

import (
	"context"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const (
	testPantumSerialOID  = "1.3.6.1.4.1.40093.1.1.1.5"
	testPantumEngineOID  = "1.3.6.1.4.1.40093.1.1.3.12"
	testPantumMirrorOID  = "1.3.6.1.4.1.40093.6.4.1"
	testPantumDrumOID    = "1.3.6.1.4.1.40093.1.1.3.11"
	testPantumSerial     = "CQ4NV0006H"
	testPantumEngineLife = int64(4313)
	testPantumDrumPages  = int64(5003)
)

// ADR-0071
func pantumM7310MIB() map[string]snmp.PDU {
	return map[string]snmp.PDU{
		testPantumSerialOID:          snmp.StrPDU(testPantumSerialOID, testPantumSerial),
		snmp.OIDPrtMarkerLifeCount:   snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 0),
		snmp.OIDPrtMarkerCounterUnit: snmp.IntPDU(snmp.OIDPrtMarkerCounterUnit, 7),
		testPantumEngineOID:          snmp.IntPDU(testPantumEngineOID, testPantumEngineLife),
		testPantumMirrorOID:          snmp.IntPDU(testPantumMirrorOID, testPantumEngineLife),
		testPantumDrumOID:            snmp.IntPDU(testPantumDrumOID, testPantumDrumPages),
	}
}

func pollPantumOnce(t *testing.T, mib map[string]snmp.PDU) []proto.CounterReading {
	t.Helper()
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) { return mapSession(mib), nil }
	d := &device{serial: testPantumSerial, host: "192.0.2.73", manufacturer: "Pantum"}
	a.devices[d.serial] = d
	a.pollCountersFor(context.Background(), []*device{d}, true)
	var readings []proto.CounterReading
	for _, batch := range batchesOfKind(t, a, proto.KindCounters) {
		readings = append(readings, batch.Counters...)
	}
	return readings
}

func TestPantumZeroStandardTotalUsesEngineCounter(t *testing.T) {
	readings := pollPantumOnce(t, pantumM7310MIB())
	if len(readings) != 1 {
		t.Fatalf("readings = %d, want 1", len(readings))
	}
	r := readings[0]
	if r.Total == nil || *r.Total != testPantumEngineLife {
		t.Fatalf("total = %v, want the engine life count %d", r.Total, testPantumEngineLife)
	}
	if r.TotalUnit != proto.CounterUnitImpressions {
		t.Fatalf("total unit = %q, want the live standard unit", r.TotalUnit)
	}
	if r.Scan != nil {
		t.Fatalf("scan = %d, want none: the drum counter is no scan meter", *r.Scan)
	}
	if r.Mono != nil || r.Color != nil || r.HasSplit {
		t.Fatalf("pantum reading must stay split-free: %+v", r)
	}
	if r.CounterRule != "builtin:builtin:auto:mono=false" {
		t.Fatalf("counter rule changed to %q; the server would hold the series", r.CounterRule)
	}
}

func TestPantumMissedEngineReadDoesNotUploadStandardZero(t *testing.T) {
	mib := pantumM7310MIB()
	delete(mib, testPantumEngineOID)
	delete(mib, testPantumMirrorOID)
	delete(mib, testPantumDrumOID)
	for _, r := range pollPantumOnce(t, mib) {
		if r.Total != nil {
			t.Fatalf("uploaded total %d without the engine counter", *r.Total)
		}
	}
}
