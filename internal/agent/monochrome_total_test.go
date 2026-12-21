package agent

import (
	"context"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const (
	testRicohRoot            = "1.3.6.1.4.1.367.3.2.1"
	testRicohCounterTypeCol  = testRicohRoot + ".2.19.5.1.2"
	testRicohCounterValueCol = testRicohRoot + ".2.19.5.1.9"
	testRicohTotalCounterOID = testRicohRoot + ".2.19.1.0"
	testRicohSerialOID       = testRicohRoot + ".2.1.4.0"
	testRicohModelOID        = testRicohRoot + ".1.1.1.1.0"
)

type ricohCounterSession struct {
	serial     string
	model      string
	total      int64
	mono       int64
	color      *int64
	monoMarker bool
}

func (session *ricohCounterSession) Get(oids []string) ([]snmp.PDU, error) {
	values := map[string]snmp.PDU{
		snmp.OIDPrtGeneralSerialNumber: snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, session.serial),
		snmp.OIDPrtMarkerLifeCount:     snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, session.total),
		snmp.OIDPrtMarkerCounterUnit:   snmp.IntPDU(snmp.OIDPrtMarkerCounterUnit, 8),
		testRicohTotalCounterOID:       snmp.IntPDU(testRicohTotalCounterOID, session.total),
		testRicohSerialOID:             snmp.StrPDU(testRicohSerialOID, session.serial),
		testRicohModelOID:              snmp.StrPDU(testRicohModelOID, session.model),
	}
	return mapSession(values).Get(oids)
}

func (session *ricohCounterSession) Walk(oid string) ([]snmp.PDU, error) {
	if session.monoMarker {
		switch oid {
		case snmp.OIDPrtMarkerProcessColors:
			return []snmp.PDU{snmp.IntPDU(oid+".1.1", 1)}, nil
		case snmp.OIDPrtMarkerSpotColors:
			return []snmp.PDU{snmp.IntPDU(oid+".1.1", 0)}, nil
		case snmp.OIDPrtMarkerColorantVal:
			return []snmp.PDU{snmp.StrPDU(oid+".1.1", "black"), snmp.StrPDU(oid+".1.2", "other")}, nil
		}
	}
	switch oid {
	case testRicohCounterTypeCol:
		rows := []snmp.PDU{snmp.IntPDU(oid+".1", 609)}
		if session.color != nil {
			rows = append(rows, snmp.IntPDU(oid+".2", 608))
		}
		return rows, nil
	case testRicohCounterValueCol:
		rows := []snmp.PDU{snmp.IntPDU(oid+".1", session.mono)}
		if session.color != nil {
			rows = append(rows, snmp.IntPDU(oid+".2", *session.color))
		}
		return rows, nil
	default:
		return nil, nil
	}
}

func (session *ricohCounterSession) Close() error { return nil }

func TestCompiledMonochromeTotalCertificationRequiresFullIdentity(t *testing.T) {
	tests := []struct {
		name   string
		device *device
		want   bool
	}{
		{
			name:   "exact identity with normalized whitespace and leading OID dot",
			device: &device{manufacturer: "ricoh", model: " RICOH  IM 550 ", sysObjectID: ".1.3.6.1.4.1.367.1.1"},
			want:   true,
		},
		{name: "manufacturer mismatch", device: &device{manufacturer: "Other", model: "RICOH IM 550", sysObjectID: "1.3.6.1.4.1.367.1.1"}},
		{name: "model mismatch", device: &device{manufacturer: "Ricoh", model: "RICOH IM C3000", sysObjectID: "1.3.6.1.4.1.367.1.1"}},
		{name: "enterprise mismatch", device: &device{manufacturer: "Ricoh", model: "RICOH IM 550", sysObjectID: "1.3.6.1.4.1.1347.1"}},
		{name: "OID prefix boundary mismatch", device: &device{manufacturer: "Ricoh", model: "RICOH IM 550", sysObjectID: "1.3.6.1.4.1.3670.1"}},
		{name: "missing identity", device: &device{manufacturer: "Ricoh", model: "RICOH IM 550"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasCompiledMonochromeTotalCertification(test.device); got != test.want {
				t.Fatalf("certification = %t, want %t", got, test.want)
			}
		})
	}
}

func TestRicohIM550SendsWholeMachineTotalAsBWCounter(t *testing.T) {
	agent := newTestAgent(t)
	printer := &device{
		serial: "3202X155875", host: "192.0.2.50", manufacturer: "Ricoh", model: "RICOH IM 550",
		sysObjectID: ".1.3.6.1.4.1.367.1.1",
	}
	agent.dialFn = func(*device) (snmp.Session, error) {
		return &ricohCounterSession{
			serial: printer.serial, model: printer.model, total: 15137, mono: 15129,
		}, nil
	}

	answered := agent.pollCountersFor(context.Background(), []*device{printer}, true)
	reading := singleCounterReading(t, agent, answered)

	if reading.Total == nil || *reading.Total != 15137 || reading.TotalUnit != proto.CounterUnitSheets ||
		reading.Mono == nil || *reading.Mono != 15137 || reading.Color != nil || reading.HasSplit ||
		reading.TotalIsMono {
		t.Fatalf("IM 550 counter reading = %+v", reading)
	}
	assertCounterCapabilityState(t, agent, proto.CapabilityStateAvailable)
}

func TestRicohColorSplitIsNotReplacedByGrandTotal(t *testing.T) {
	agent := newTestAgent(t)
	color := int64(3917)
	printer := &device{
		serial: "3109RB10208", host: "192.0.2.51", manufacturer: "Ricoh", model: "RICOH IM C3000",
		sysObjectID: "1.3.6.1.4.1.367.1.1",
	}
	agent.dialFn = func(*device) (snmp.Session, error) {
		return &ricohCounterSession{
			serial: printer.serial, model: printer.model, total: 62006, mono: 58089, color: &color,
		}, nil
	}

	answered := agent.pollCountersFor(context.Background(), []*device{printer}, true)
	reading := singleCounterReading(t, agent, answered)

	if reading.Total == nil || *reading.Total != 62006 || reading.Mono == nil || *reading.Mono != 58089 ||
		reading.Color == nil || *reading.Color != 3917 || !reading.HasSplit || reading.TotalIsMono {
		t.Fatalf("IM C3000 counter reading = %+v", reading)
	}
	assertCounterCapabilityState(t, agent, proto.CapabilityStateAvailable)
}

func TestUncertifiedMonoLookingRicohRemainsFailClosed(t *testing.T) {
	agent := newTestAgent(t)
	printer := &device{
		serial: "UNKNOWN-1", host: "192.0.2.52", manufacturer: "Ricoh", model: "RICOH UNKNOWN 550",
		sysObjectID: "1.3.6.1.4.1.367.1.1",
	}
	agent.dialFn = func(*device) (snmp.Session, error) {
		return &ricohCounterSession{serial: printer.serial, model: printer.model, total: 100, mono: 90}, nil
	}

	answered := agent.pollCountersFor(context.Background(), []*device{printer}, true)
	reading := singleCounterReading(t, agent, answered)

	if reading.Mono == nil || *reading.Mono != 90 || !reading.HasSplit {
		t.Fatalf("uncertified counter was reclassified: %+v", reading)
	}
	assertCounterCapabilityState(t, agent, proto.CapabilityStatePartial)
}

func TestLiveMonochromeRicohCounterCapabilityIsAvailable(t *testing.T) {
	agent := newTestAgent(t)
	printer := &device{
		serial: "MONO-1", host: "192.0.2.53", manufacturer: "Ricoh", model: "RICOH MP 3555",
		sysObjectID: "1.3.6.1.4.1.367.1.1",
	}
	agent.dialFn = func(*device) (snmp.Session, error) {
		return &ricohCounterSession{serial: printer.serial, model: printer.model, total: 100, mono: 90, monoMarker: true}, nil
	}

	answered := agent.pollCountersFor(context.Background(), []*device{printer}, true)
	reading := singleCounterReading(t, agent, answered)

	if reading.Mono == nil || *reading.Mono != 90 || reading.TotalIsMono || reading.TotalUnit != proto.CounterUnitSheets {
		t.Fatalf("live monochrome reading was reclassified: %+v", reading)
	}
	assertCounterCapabilityState(t, agent, proto.CapabilityStateAvailable)
}

func singleCounterReading(t *testing.T, agent *Agent, answered []string) proto.CounterReading {
	t.Helper()
	batches := batchesOfKind(t, agent, proto.KindCounters)
	if len(answered) != 1 || len(batches) != 1 || len(batches[0].Counters) != 1 {
		t.Fatalf("counter poll = answered:%v batches:%+v", answered, batches)
	}
	return batches[0].Counters[0]
}

func assertCounterCapabilityState(t *testing.T, agent *Agent, want string) {
	t.Helper()
	for _, batch := range batchesOfKind(t, agent, proto.KindCapabilities) {
		for _, capability := range batch.Capabilities {
			if capability.Metric == proto.CapabilityMetricCounter {
				if capability.State != want {
					t.Fatalf("counter capability = %+v, want state %q", capability, want)
				}
				return
			}
		}
	}
	t.Fatal("counter capability was not emitted")
}
