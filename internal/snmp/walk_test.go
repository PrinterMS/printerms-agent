package snmp

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

type fakeMIB struct {
	oids        []string
	bulkStatus  func(call int, maxRepetitions uint32) gosnmp.SNMPError
	reorderBulk bool
	loop        bool
	bulkCalls   int
	nextCalls   int
	reps        []uint32
}

func newFakeMIB(oids ...string) *fakeMIB {
	sorted := append([]string(nil), oids...)
	sort.Slice(sorted, func(i, j int) bool { return compareOIDs(sorted[i], sorted[j]) < 0 })
	return &fakeMIB{oids: sorted}
}

func (m *fakeMIB) after(oid string, n int) []gosnmp.SnmpPDU {
	var out []gosnmp.SnmpPDU
	for _, candidate := range m.oids {
		if len(out) == n {
			break
		}
		if m.loop || compareOIDs(candidate, oid) > 0 {
			out = append(out, gosnmp.SnmpPDU{Name: candidate, Type: gosnmp.Integer, Value: 1})
		}
	}
	if len(out) < n {
		out = append(out, gosnmp.SnmpPDU{Name: oid, Type: gosnmp.EndOfMibView})
	}
	return out
}

func (m *fakeMIB) transport() walkTransport {
	return walkTransport{
		getBulk: func(oid string, maxRepetitions uint32) (*gosnmp.SnmpPacket, error) {
			m.bulkCalls++
			m.reps = append(m.reps, maxRepetitions)
			if m.bulkStatus != nil {
				if status := m.bulkStatus(m.bulkCalls, maxRepetitions); status != gosnmp.NoError {
					return &gosnmp.SnmpPacket{Error: status}, nil
				}
			}
			vars := m.after(oid, int(maxRepetitions))
			if m.reorderBulk && len(vars) > 1 {
				vars[0], vars[1] = vars[1], vars[0]
			}
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		},
		getNext: func(oid string) (*gosnmp.SnmpPacket, error) {
			m.nextCalls++
			return &gosnmp.SnmpPacket{Variables: m.after(oid, 1)}, nil
		},
		get: func(oid string) (*gosnmp.SnmpPacket, error) {
			for _, candidate := range m.oids {
				if candidate == oid {
					return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Integer, Value: 1}}}, nil
				}
			}
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.NoSuchObject}}}, nil
		},
	}
}

const walkRoot = ".1.3.6.1.2.1.43.11.1.1"

func supplyRows() []string {
	return []string{
		walkRoot + ".6.1.1", walkRoot + ".6.1.2", walkRoot + ".6.1.3", walkRoot + ".6.1.4",
		walkRoot + ".9.1.1", walkRoot + ".9.1.2", walkRoot + ".9.1.3", walkRoot + ".9.1.4",
		".1.3.6.1.2.1.43.12.1.1.4.1.1",
	}
}

func walkedNames(pdus []gosnmp.SnmpPDU) []string {
	names := make([]string, 0, len(pdus))
	for _, p := range pdus {
		names = append(names, p.Name)
	}
	return names
}

func wantEightSupplyRows(t *testing.T, pdus []gosnmp.SnmpPDU, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("walk error: %v", err)
	}
	if len(pdus) != 8 {
		t.Fatalf("walked %d rows, want 8: %v", len(pdus), walkedNames(pdus))
	}
}

func TestWalkSubtreeBulkStopsAtSubtreeEnd(t *testing.T) {
	mib := newFakeMIB(supplyRows()...)
	pdus, err := walkSubtree(mib.transport(), walkRoot, true, 3)
	wantEightSupplyRows(t, pdus, err)
	if mib.nextCalls != 0 {
		t.Fatalf("healthy bulk walk fell back to GETNEXT (%d calls)", mib.nextCalls)
	}
}

func TestPacedTransportSpacesRequestsWithoutChangingTheResult(t *testing.T) {
	mib := newFakeMIB(supplyRows()...)
	start := time.Now()
	pdus, err := walkSubtree(pacedTransport(context.Background(), mib.transport(), 5*time.Millisecond), walkRoot, true, 3)
	wantEightSupplyRows(t, pdus, err)
	if elapsed := time.Since(start); elapsed < 10*time.Millisecond {
		t.Fatalf("paced walk took %s, want at least two paced requests", elapsed)
	}
}

func TestPacedTransportStopsWhenCancelled(t *testing.T) {
	mib := newFakeMIB(supplyRows()...)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := walkSubtree(pacedTransport(ctx, mib.transport(), time.Hour), walkRoot, true, 3)
	if !errors.Is(err, context.Canceled) || mib.nextCalls != 0 {
		t.Fatalf("cancelled paced walk error = %v, next calls = %d", err, mib.nextCalls)
	}
}

func TestWalkSubtreeHalvesWindowOnTooBig(t *testing.T) {
	mib := newFakeMIB(supplyRows()...)
	mib.bulkStatus = func(_ int, maxRepetitions uint32) gosnmp.SNMPError {
		if maxRepetitions > 4 {
			return gosnmp.TooBig
		}
		return gosnmp.NoError
	}
	pdus, err := walkSubtree(mib.transport(), walkRoot, true, 15)
	wantEightSupplyRows(t, pdus, err)
	if mib.reps[0] != 15 || mib.reps[1] != 7 || mib.reps[2] != 3 {
		t.Fatalf("window sizes = %v, want 15, 7, 3, ...", mib.reps)
	}
}

func TestWalkSubtreeGenErrMidTableFallsBackToGetNext(t *testing.T) {
	mib := newFakeMIB(supplyRows()...)
	mib.bulkStatus = func(call int, _ uint32) gosnmp.SNMPError {
		if call >= 2 {
			return gosnmp.GenErr
		}
		return gosnmp.NoError
	}
	pdus, err := walkSubtree(mib.transport(), walkRoot, true, 3)
	wantEightSupplyRows(t, pdus, err)
	if mib.nextCalls == 0 {
		t.Fatal("genErr did not fall back to GETNEXT")
	}
}

func TestWalkSubtreeToleratesOutOfOrderResponder(t *testing.T) {
	mib := newFakeMIB(supplyRows()...)
	mib.reorderBulk = true
	pdus, err := walkSubtree(mib.transport(), walkRoot, true, 4)
	wantEightSupplyRows(t, pdus, err)
}

func TestWalkSubtreeRejectsLoopingResponder(t *testing.T) {
	mib := newFakeMIB(supplyRows()...)
	mib.loop = true
	_, err := walkSubtree(mib.transport(), walkRoot, true, 3)
	if !errors.Is(err, errWalkRepeated) {
		t.Fatalf("looping responder error = %v, want errWalkRepeated", err)
	}
}

func TestWalkSubtreeV1GetNextEndsOnNoSuchName(t *testing.T) {
	mib := newFakeMIB(walkRoot+".6.1.1", walkRoot+".6.1.2")
	transport := mib.transport()
	getNext := transport.getNext
	transport.getNext = func(oid string) (*gosnmp.SnmpPacket, error) {
		if oid == walkRoot+".6.1.2" {
			return &gosnmp.SnmpPacket{Error: gosnmp.NoSuchName}, nil
		}
		return getNext(oid)
	}
	pdus, err := walkSubtree(transport, walkRoot, false, 15)
	if err != nil || len(pdus) != 2 || mib.bulkCalls != 0 {
		t.Fatalf("v1 walk = %v, %v (bulk calls %d)", walkedNames(pdus), err, mib.bulkCalls)
	}
}

func TestWalkSubtreeReadsLeafRoot(t *testing.T) {
	leaf := ".1.3.6.1.2.1.43.10.2.1.4.1.1"
	mib := newFakeMIB(leaf, ".1.3.6.1.2.1.43.10.2.1.5.1.1")
	pdus, err := walkSubtree(mib.transport(), leaf, true, 15)
	if err != nil || len(pdus) != 1 || pdus[0].Name != leaf {
		t.Fatalf("leaf walk = %v, %v", walkedNames(pdus), err)
	}
}

func TestWalkSubtreeCapsRows(t *testing.T) {
	rows := make([]string, 0, maxWalkRows+5)
	for i := 1; i <= maxWalkRows+5; i++ {
		rows = append(rows, walkRoot+".6.1."+itoa(i))
	}
	mib := newFakeMIB(rows...)
	pdus, err := walkSubtree(mib.transport(), walkRoot, true, 50)
	if !errors.Is(err, ErrWalkLimit) || len(pdus) != maxWalkRows {
		t.Fatalf("capped walk = %d rows, %v", len(pdus), err)
	}
}

func TestCompareOIDsIsNumeric(t *testing.T) {
	if compareOIDs(".1.3.6.1.9", ".1.3.6.1.10") >= 0 || compareOIDs("1.3.6", "1.3.6.1") >= 0 ||
		compareOIDs("1.3.6.1", "1.3.6.1") != 0 || compareOIDs("1.3.7", "1.3.6.9") <= 0 {
		t.Fatal("compareOIDs does not order numerically")
	}
}

func itoa(i int) string {
	const digits = "0123456789"
	if i == 0 {
		return "0"
	}
	var out []byte
	for ; i > 0; i /= 10 {
		out = append([]byte{digits[i%10]}, out...)
	}
	return string(out)
}

func octetMIB(rows, valueSize int) (walkTransport, []byte) {
	packet := make([]byte, valueSize)
	for i := range packet {
		packet[i] = 'x'
	}
	names := make([]string, 0, rows)
	for i := 1; i <= rows; i++ {
		names = append(names, walkRoot+".6.1."+itoa(i))
	}
	next := func(oid string, n int) []gosnmp.SnmpPDU {
		var out []gosnmp.SnmpPDU
		for _, name := range names {
			if len(out) == n {
				break
			}
			if compareOIDs(name, oid) > 0 {
				out = append(out, gosnmp.SnmpPDU{Name: name, Type: gosnmp.OctetString, Value: packet[:valueSize]})
			}
		}
		if len(out) < n {
			out = append(out, gosnmp.SnmpPDU{Name: oid, Type: gosnmp.EndOfMibView})
		}
		return out
	}
	return walkTransport{
		getBulk: func(oid string, maxRepetitions uint32) (*gosnmp.SnmpPacket, error) {
			return &gosnmp.SnmpPacket{Variables: next(oid, int(maxRepetitions))}, nil
		},
		getNext: func(oid string) (*gosnmp.SnmpPacket, error) {
			return &gosnmp.SnmpPacket{Variables: next(oid, 1)}, nil
		},
		get: func(string) (*gosnmp.SnmpPacket, error) { return &gosnmp.SnmpPacket{}, nil },
	}, packet
}

func TestWalkSubtreeCapsRetainedBytes(t *testing.T) {
	transport, _ := octetMIB(1000, maxWalkValueBytes)
	pdus, err := walkSubtree(transport, walkRoot, true, 50)
	if !errors.Is(err, ErrWalkLimit) {
		t.Fatalf("walk error = %v, want ErrWalkLimit", err)
	}
	retained := 0
	for _, pdu := range pdus {
		value, _ := pdu.Value.([]byte)
		retained += len(pdu.Name) + len(value)
	}
	if len(pdus) == 0 || len(pdus) >= 1000 || retained > maxWalkBytes {
		t.Fatalf("capped walk = %d rows, %d bytes (cap %d)", len(pdus), retained, maxWalkBytes)
	}
}

func TestWalkSubtreeCopiesAndTruncatesOctetValues(t *testing.T) {
	transport, packet := octetMIB(3, maxWalkValueBytes+100)
	pdus, err := walkSubtree(transport, walkRoot, true, 50)
	if err != nil || len(pdus) != 3 {
		t.Fatalf("walk = %d rows, %v", len(pdus), err)
	}
	packet[0] = 'y'
	for _, pdu := range pdus {
		value, _ := pdu.Value.([]byte)
		if len(value) != maxWalkValueBytes || value[0] != 'x' {
			t.Fatalf("value len %d first %q: want a %d-byte private copy", len(value), value[:1], maxWalkValueBytes)
		}
	}
}

func TestConvertPDUsCopiesOctetValues(t *testing.T) {
	packet := []byte("hello world")
	pdus := convertPDUs([]gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.5.0", Type: gosnmp.OctetString, Value: packet[:5]}})
	packet[0] = 'J'
	if len(pdus) != 1 || string(pdus[0].Bytes) != "hello" {
		t.Fatalf("convertPDUs() = %+v, want a private copy", pdus)
	}
}
