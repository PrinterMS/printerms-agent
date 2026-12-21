package agent

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type mapSession map[string]snmp.PDU

func (s mapSession) Get(oids []string) ([]snmp.PDU, error) {
	out := make([]snmp.PDU, 0, len(oids))
	for _, oid := range oids {
		if pdu, ok := s[oid]; ok {
			out = append(out, pdu)
		}
	}
	return out, nil
}

func (s mapSession) Walk(root string) ([]snmp.PDU, error) {
	var oids []string
	for oid := range s {
		if strings.HasPrefix(oid, root+".") {
			oids = append(oids, oid)
		}
	}
	sort.Strings(oids)
	out := make([]snmp.PDU, 0, len(oids))
	for _, oid := range oids {
		out = append(out, s[oid])
	}
	return out, nil
}

func (mapSession) Close() error { return nil }

func serialOnly(serial string) mapSession {
	return mapSession{snmp.OIDPrtGeneralSerialNumber: snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, serial)}
}

func TestDocumentScannerUploadsItsScanMeterWithoutAPrintMeter(t *testing.T) {
	agent := newTestAgent(t)
	sender := &device{
		serial: "SCANNER-1", host: "192.0.2.60", manufacturer: "HP", model: "HP 9250C Digital Sender",
		sysObjectID: "1.3.6.1.4.1.11.2.3.9.5",
	}
	simplex, duplex := "1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.1.1", "1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.1.3"
	agent.dialFn = func(*device) (snmp.Session, error) {
		return mapSession{
			snmp.OIDPrtGeneralSerialNumber: snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, sender.serial),
			simplex + ".2.0":               snmp.IntPDU(simplex+".2.0", 473),
			simplex + ".3.0":               snmp.IntPDU(simplex+".3.0", 4),
			simplex + ".26.0":              snmp.IntPDU(simplex+".26.0", 2964),
			duplex + ".2.0":                snmp.IntPDU(duplex+".2.0", 17),
			duplex + ".26.0":               snmp.IntPDU(duplex+".26.0", 599),
		}, nil
	}

	answered := agent.pollCountersFor(context.Background(), []*device{sender}, true)
	reading := singleCounterReading(t, agent, answered)

	if reading.Scan == nil || *reading.Scan != 4057 || reading.Total != nil || reading.TotalUnit != "" ||
		reading.Mono != nil || reading.Color != nil || reading.HasSplit || reading.TotalIsMono {
		t.Fatalf("digital sender counter reading = %+v", reading)
	}
}

func TestEpsonInkTankReportsItsMonoColorSplit(t *testing.T) {
	agent := newTestAgent(t)
	printer := &device{
		serial: "EPSON-1", host: "192.0.2.61", manufacturer: "Epson", model: "EPSON L3270 Series",
		sysObjectID: "1.3.6.1.4.1.1248.1.1.2.1.3.5.69.69.80.83.50",
	}
	mono, color := "1.3.6.1.4.1.1248.1.2.2.27.1.1.3.1.1", "1.3.6.1.4.1.1248.1.2.2.27.1.1.4.1.1"
	agent.dialFn = func(*device) (snmp.Session, error) {
		return mapSession{
			snmp.OIDPrtGeneralSerialNumber: snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, printer.serial),
			snmp.OIDPrtMarkerLifeCount:     snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 4294),
			snmp.OIDPrtMarkerCounterUnit:   snmp.IntPDU(snmp.OIDPrtMarkerCounterUnit, 7),
			mono:                           snmp.IntPDU(mono, 4079),
			color:                          snmp.IntPDU(color, 215),
		}, nil
	}

	answered := agent.pollCountersFor(context.Background(), []*device{printer}, true)
	reading := singleCounterReading(t, agent, answered)

	if reading.Total == nil || *reading.Total != 4294 || reading.TotalUnit != proto.CounterUnitImpressions ||
		reading.Mono == nil || *reading.Mono != 4079 || reading.Color == nil || *reading.Color != 215 ||
		!reading.HasSplit || reading.TotalIsMono {
		t.Fatalf("Epson counter reading = %+v", reading)
	}
	assertCounterCapabilityState(t, agent, proto.CapabilityStateAvailable)
}
