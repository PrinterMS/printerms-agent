package snmp

import (
	"errors"
	"math"
	"strconv"
	"testing"

	"github.com/gosnmp/gosnmp"
)

type rawResponseSession struct {
	getPDUs  []PDU
	getErr   error
	walkPDUs []PDU
	walkErr  error
}

func (s *rawResponseSession) Get([]string) ([]PDU, error) { return s.getPDUs, s.getErr }
func (s *rawResponseSession) Walk(string) ([]PDU, error)  { return s.walkPDUs, s.walkErr }
func (s *rawResponseSession) Close() error                { return nil }

func TestCollectCountersRejectsDuplicateScalarBindings(t *testing.T) {
	session := &rawResponseSession{getPDUs: []PDU{
		IntPDU(OIDPrtMarkerLifeCount, 100),
		IntPDU(OIDPrtMarkerLifeCount, 200),
	}}

	counters, err := CollectCounters(session)

	if !errors.Is(err, errInvalidScalarResponse) || counters.Total != nil {
		t.Fatalf("CollectCounters() = %+v, %v; want ambiguous response rejected", counters, err)
	}
}

func TestCollectStatusRejectsUnrequestedScalarBinding(t *testing.T) {
	session := &rawResponseSession{getPDUs: []PDU{
		IntPDU(OIDHrPrinterStatus, 3),
		IntPDU("1.3.6.1.4.1.99999.1.0", 7),
	}}

	status, err := CollectStatus(session)

	if !errors.Is(err, errInvalidScalarResponse) || status.PrinterStatus != "unknown" ||
		status.DetectedErrorStateAvailable || status.PageTotal != nil {
		t.Fatalf("CollectStatus() = %+v, %v; want unrequested binding rejected", status, err)
	}
}

func TestCollectSuppliesRejectsAmbiguousWalk(t *testing.T) {
	validOID := supplyOID("6", "1.1")
	tests := []struct {
		name string
		pdus []PDU
	}{
		{name: "duplicate", pdus: []PDU{StrPDU(validOID, "Black Toner"), StrPDU(validOID, "Cyan Toner")}},
		{name: "out of subtree", pdus: []PDU{StrPDU("1.3.6.1.4.1.99999.1", "Black Toner")}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := CollectSupplies(&rawResponseSession{walkPDUs: test.pdus})
			if !errors.Is(err, errInvalidWalkResponse) {
				t.Fatalf("CollectSupplies() error = %v, want invalid walk response", err)
			}
		})
	}
}

func TestCollectSuppliesRejectsWalkLimit(t *testing.T) {
	pdus := make([]PDU, 0, maxWalkRows)
	for i := 0; i < maxWalkRows; i++ {
		pdus = append(pdus, StrPDU(supplyOID("6", "1."+strconv.Itoa(i+1)), "Black Toner"))
	}

	_, err := CollectSupplies(&rawResponseSession{walkPDUs: pdus})

	if !errors.Is(err, ErrWalkLimit) {
		t.Fatalf("CollectSupplies() error = %v, want walk limit", err)
	}
}

func TestCollectAlertsPreservesBoundedWalkPrefixAsIncomplete(t *testing.T) {
	pdus := make([]PDU, 0, maxWalkRows)
	for i := 0; i < maxWalkRows; i++ {
		pdus = append(pdus, IntPDU(ColAlertSeverityLevel+".1."+strconv.Itoa(i+1), 3))
	}

	alerts, complete, err := CollectAlerts(&rawResponseSession{walkPDUs: pdus, walkErr: ErrWalkLimit})

	if err != nil || complete || len(alerts) != maxAlertRows {
		t.Fatalf("CollectAlerts() = %d, %t, %v; want bounded partial evidence", len(alerts), complete, err)
	}
}

func TestCollectAlertsRejectsInvalidCappedPrefix(t *testing.T) {
	pdus := []PDU{IntPDU("1.3.6.1.4.1.99999.1", 3)}

	_, _, err := CollectAlerts(&rawResponseSession{walkPDUs: pdus, walkErr: ErrWalkLimit})

	if !errors.Is(err, errInvalidWalkResponse) {
		t.Fatalf("CollectAlerts() error = %v, want invalid walk response", err)
	}
}

func TestConvertPDUsRejectsUnsignedValueOutsideWireRange(t *testing.T) {
	pdus := convertPDUs([]gosnmp.SnmpPDU{{
		Name: "1.3.6.1.4.1.55555.1.0", Type: gosnmp.Counter64, Value: uint64(math.MaxUint64),
	}})

	if len(pdus) != 0 {
		t.Fatalf("convertPDUs() = %+v, want out-of-range value omitted", pdus)
	}
}

func TestConvertGetResponseDistinguishesMissingFromProtocolFailure(t *testing.T) {
	missing, err := convertGetResponse(&gosnmp.SnmpPacket{Error: gosnmp.NoSuchName, ErrorIndex: 1}, true)
	if err != nil || len(missing) != 0 {
		t.Fatalf("v1 noSuchName = %+v, %v; want absent optional binding", missing, err)
	}
	if _, err := convertGetResponse(&gosnmp.SnmpPacket{Error: gosnmp.GenErr, ErrorIndex: 2}, true); err == nil {
		t.Fatal("v1 genErr was silently treated as an absent binding")
	}
	if _, err := convertGetResponse(&gosnmp.SnmpPacket{Error: gosnmp.NoSuchName, ErrorIndex: 1}, false); err == nil {
		t.Fatal("non-v1 noSuchName response was silently accepted")
	}
	if _, err := convertGetResponse(nil, true); err == nil {
		t.Fatal("nil response packet was silently accepted")
	}
}
