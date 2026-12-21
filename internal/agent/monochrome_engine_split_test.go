package agent

import (
	"context"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const (
	testHPRoot      = "1.3.6.1.4.1.11.2.3.9.4.2.1"
	testHPTotalOID  = testHPRoot + ".4.1.2.5.0"
	testHPMonoOID   = testHPRoot + ".4.1.2.6.0"
	testHPColorOID  = testHPRoot + ".4.1.2.7.0"
	testHPSerialOID = testHPRoot + ".1.3.3.0"
	testHPModelOID  = testHPRoot + ".1.3.2.0"
)

type hpCounterSession struct {
	serial, model     string
	total, mono       int64
	color             *int64
	process, spot     int64
	colorant          string
	withoutMarkerRows bool
}

func (session *hpCounterSession) Get(oids []string) ([]snmp.PDU, error) {
	values := map[string]snmp.PDU{
		snmp.OIDPrtGeneralSerialNumber: snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, session.serial),
		snmp.OIDPrtMarkerLifeCount:     snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, session.total),
		snmp.OIDPrtMarkerCounterUnit:   snmp.IntPDU(snmp.OIDPrtMarkerCounterUnit, 7),
		testHPTotalOID:                 snmp.IntPDU(testHPTotalOID, session.total),
		testHPMonoOID:                  snmp.IntPDU(testHPMonoOID, session.mono),
		testHPSerialOID:                snmp.StrPDU(testHPSerialOID, session.serial),
		testHPModelOID:                 snmp.StrPDU(testHPModelOID, session.model),
	}
	if session.color != nil {
		values[testHPColorOID] = snmp.IntPDU(testHPColorOID, *session.color)
	}
	return mapSession(values).Get(oids)
}

func (session *hpCounterSession) Walk(oid string) ([]snmp.PDU, error) {
	if session.withoutMarkerRows {
		return nil, nil
	}
	switch oid {
	case snmp.OIDPrtMarkerProcessColors:
		return []snmp.PDU{snmp.IntPDU(oid+".1.1", session.process)}, nil
	case snmp.OIDPrtMarkerSpotColors:
		return []snmp.PDU{snmp.IntPDU(oid+".1.1", session.spot)}, nil
	case snmp.OIDPrtMarkerColorantVal:
		return []snmp.PDU{snmp.StrPDU(oid+".1.1", session.colorant)}, nil
	}
	return nil, nil
}

func (session *hpCounterSession) Close() error { return nil }

func newHPM404dwSession(serial string) *hpCounterSession {
	zero := int64(0)
	return &hpCounterSession{
		serial: serial, model: "HP LaserJet Pro M404dw", total: 39478, mono: 22592, color: &zero,
		process: 1, spot: 0, colorant: "Black Cartridge",
	}
}

func pollHP(t *testing.T, session *hpCounterSession) proto.CounterReading {
	t.Helper()
	agent := newTestAgent(t)
	printer := &device{
		serial: session.serial, host: "192.0.2.60", manufacturer: "HP", model: session.model,
		sysObjectID: "1.3.6.1.4.1.11.2.3.9.1",
	}
	agent.dialFn = func(*device) (snmp.Session, error) { return session, nil }
	answered := agent.pollCountersFor(context.Background(), []*device{printer}, true)
	return singleCounterReading(t, agent, answered)
}

func TestProvenMonochromeEngineBillsTotalWhenItsBWMeterDisagrees(t *testing.T) {
	reading := pollHP(t, newHPM404dwSession("HP-M404"))

	if reading.Total == nil || *reading.Total != 39478 || reading.TotalUnit != proto.CounterUnitImpressions ||
		reading.Mono == nil || *reading.Mono != 39478 || reading.Color == nil || *reading.Color != 0 ||
		!reading.HasSplit {
		t.Fatalf("M404dw counter reading = %+v", reading)
	}
}

func TestProvenMonochromeEngineSmallGapBillsTotal(t *testing.T) {
	session := newHPM404dwSession("HP-4103")
	session.model, session.total, session.mono = "HP LaserJet Pro MFP 4103fdw", 31033, 31028

	reading := pollHP(t, session)

	if reading.Mono == nil || *reading.Mono != 31033 || reading.Color == nil || *reading.Color != 0 || !reading.HasSplit {
		t.Fatalf("4103fdw counter reading = %+v", reading)
	}
}

func TestDisagreeingSplitWithoutMonochromeProofStaysWithheld(t *testing.T) {
	session := newHPM404dwSession("HP-NOPROOF")
	session.withoutMarkerRows = true

	reading := pollHP(t, session)

	if reading.Mono != nil || reading.Color != nil || !reading.HasSplit {
		t.Fatalf("unproven counter reading = %+v", reading)
	}
}

func TestColorEngineDisagreeingSplitStaysWithheld(t *testing.T) {
	session := newHPM404dwSession("HP-COLOR")
	session.process, session.colorant = 4, "cyan"

	reading := pollHP(t, session)

	if reading.Mono != nil || reading.Color != nil || !reading.HasSplit {
		t.Fatalf("color counter reading = %+v", reading)
	}
}

func TestMonochromeEngineWithColorPagesStaysWithheld(t *testing.T) {
	session := newHPM404dwSession("HP-COLORPAGES")
	color := int64(12)
	session.color = &color

	reading := pollHP(t, session)

	if reading.Mono != nil || reading.Color != nil || !reading.HasSplit {
		t.Fatalf("color-pages counter reading = %+v", reading)
	}
}

const (
	testLexTypeCol = "1.3.6.1.4.1.641.6.4.2.1.1.2"
	testLexValCol  = "1.3.6.1.4.1.641.6.4.2.1.1.4"
)

type lexmarkMonoSession struct{ hpCounterSession }

func (session *lexmarkMonoSession) Get(oids []string) ([]snmp.PDU, error) {
	values := map[string]snmp.PDU{
		snmp.OIDPrtGeneralSerialNumber: snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, session.serial),
		snmp.OIDPrtMarkerLifeCount:     snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, session.total),
		snmp.OIDPrtMarkerCounterUnit:   snmp.IntPDU(snmp.OIDPrtMarkerCounterUnit, 7),
	}
	return mapSession(values).Get(oids)
}

func (session *lexmarkMonoSession) Walk(oid string) ([]snmp.PDU, error) {
	switch oid {
	case testLexTypeCol:
		return []snmp.PDU{snmp.IntPDU(oid+".1.1", 2), snmp.IntPDU(oid+".1.2", 3)}, nil
	case testLexValCol:
		return []snmp.PDU{snmp.IntPDU(oid+".1.1", session.total), snmp.IntPDU(oid+".1.2", session.mono)}, nil
	}
	return session.hpCounterSession.Walk(oid)
}

func TestMonochromeLexmarkOnImpressionsFirmwareBillsTotal(t *testing.T) {
	session := &lexmarkMonoSession{hpCounterSession{
		serial: "LEX-MX431", model: "Lexmark MX431adw", total: 50120, mono: 26040,
		process: 1, spot: 0, colorant: "black",
	}}
	agent := newTestAgent(t)
	printer := &device{serial: session.serial, host: "192.0.2.61", manufacturer: "Lexmark", model: session.model}
	agent.dialFn = func(*device) (snmp.Session, error) { return session, nil }

	reading := singleCounterReading(t, agent, agent.pollCountersFor(context.Background(), []*device{printer}, true))

	if reading.Total == nil || *reading.Total != 50120 || reading.Mono == nil || *reading.Mono != 50120 ||
		reading.Color != nil || !reading.HasSplit {
		t.Fatalf("Lexmark mono counter reading = %+v", reading)
	}
}
