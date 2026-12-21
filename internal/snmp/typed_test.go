package snmp

import (
	"errors"
	"math"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

type typedMIB struct {
	vars     []gosnmp.SnmpPDU
	timeouts map[string]int
	bulkErr  error
	calls    []string
}

func (m *typedMIB) next(oid string, n int) *gosnmp.SnmpPacket {
	pkt := &gosnmp.SnmpPacket{}
	for _, v := range m.vars {
		if compareOIDs(oid, v.Name) < 0 {
			pkt.Variables = append(pkt.Variables, v)
			if len(pkt.Variables) == n {
				break
			}
		}
	}
	if len(pkt.Variables) == 0 {
		pkt.Variables = []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.EndOfMibView}}
	}
	return pkt
}

func (m *typedMIB) timedOut(oid string) bool {
	if m.timeouts[oid] > 0 {
		m.timeouts[oid]--
		return true
	}
	return m.timeouts["*"] > 0
}

func (m *typedMIB) transport() walkTransport {
	return walkTransport{
		getBulk: func(oid string, n uint32) (*gosnmp.SnmpPacket, error) {
			m.calls = append(m.calls, "bulk "+oid)
			if m.bulkErr != nil {
				return nil, m.bulkErr
			}
			if m.timedOut(oid) {
				return nil, errors.New("request timeout (after 0 retries)")
			}
			return m.next(oid, int(n)), nil
		},
		getNext: func(oid string) (*gosnmp.SnmpPacket, error) {
			m.calls = append(m.calls, "next "+oid)
			if m.timedOut(oid) {
				return nil, errors.New("request timeout (after 0 retries)")
			}
			return m.next(oid, 1), nil
		},
	}
}

func typedFixture() *typedMIB {
	return &typedMIB{timeouts: map[string]int{}, vars: []gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.2.1.43.10.2.1.4.1.1", Type: gosnmp.Counter32, Value: uint(123456)},
		{Name: ".1.3.6.1.2.1.43.11.1.1.6.1.1", Type: gosnmp.OctetString, Value: []byte("Black Toner")},
		{Name: ".1.3.6.1.2.1.43.11.1.1.9.1.1", Type: gosnmp.Integer, Value: 40},
		{Name: ".1.3.6.1.2.1.43.16.5.1.2.1.1", Type: gosnmp.OctetString, Value: []byte("SC542")},
		{Name: ".1.3.6.1.2.1.43.18.1.1.8.1.1", Type: gosnmp.OctetString, Value: []byte("Service call")},
		{Name: ".1.3.6.1.2.1.44.1.0", Type: gosnmp.Integer, Value: 1},
	}}
}

func valueOIDs(values []Value) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, v.OID)
	}
	return out
}

func TestTypedWalkPagesSkipsAndStopsAtTheSubtree(t *testing.T) {
	m := typedFixture()
	result, err := walkTyped(m.transport(), WalkRequest{Root: "1.3.6.1.2.1.43", Skip: []string{"1.3.6.1.2.1.43.16"}}, true, 2, time.Now)
	if err != nil || !result.Complete || result.Cut {
		t.Fatalf("result = %+v, %v", result, err)
	}
	want := []string{"1.3.6.1.2.1.43.10.2.1.4.1.1", "1.3.6.1.2.1.43.11.1.1.6.1.1", "1.3.6.1.2.1.43.11.1.1.9.1.1", "1.3.6.1.2.1.43.18.1.1.8.1.1"}
	if !slices.Equal(valueOIDs(result.Values), want) || result.Last != want[3] {
		t.Fatalf("values = %v, last %s", valueOIDs(result.Values), result.Last)
	}
	if result.Values[0].Type != TypeCounter32 || result.Values[0].Int != 123456 || result.Values[1].Type != TypeOctetString {
		t.Fatalf("types = %+v", result.Values[:2])
	}
}

func TestTypedWalkCutsAtTheLimitAndResumesAfterTheCursor(t *testing.T) {
	m := typedFixture()
	first, err := walkTyped(m.transport(), WalkRequest{Root: "1.3.6.1.2.1.43", Limit: 2}, true, 10, time.Now)
	if err != nil || !first.Cut || first.Complete || len(first.Values) != 2 || first.Cursor != "1.3.6.1.2.1.43.11.1.1.6.1.1" {
		t.Fatalf("first = %+v, %v", first, err)
	}
	rest, err := walkTyped(m.transport(), WalkRequest{Root: "1.3.6.1.2.1.43", After: first.Cursor}, false, 10, time.Now)
	if err != nil || !rest.Complete || len(rest.Values) != 3 || rest.Values[0].OID != "1.3.6.1.2.1.43.11.1.1.9.1.1" {
		t.Fatalf("rest = %+v, %v", rest, err)
	}
	expired, _ := walkTyped(m.transport(), WalkRequest{Root: "1.3.6.1.2.1.43", Deadline: time.Now().Add(-time.Second)}, true, 10, time.Now)
	if !expired.Cut || len(expired.Values) != 0 {
		t.Fatalf("a past deadline must cut before any request: %+v", expired)
	}
}

func TestTypedWalkStopsAfterConsecutiveTimeouts(t *testing.T) {
	m := typedFixture()
	m.timeouts["*"] = 1
	_, err := walkTyped(m.transport(), WalkRequest{Root: "1.3.6.1.2.1.43", MaxTimeouts: 3}, true, 10, time.Now)
	if !errors.Is(err, ErrStoppedAnswering) {
		t.Fatalf("err = %v", err)
	}
	m = typedFixture()
	m.timeouts[".1.3.6.1.2.1.43"] = 1
	result, err := walkTyped(m.transport(), WalkRequest{Root: "1.3.6.1.2.1.43", MaxTimeouts: 3}, true, 10, time.Now)
	if err != nil || !result.Complete || len(result.Values) != 5 || !strings.HasPrefix(m.calls[1], "next ") {
		t.Fatalf("one timeout falls back to getnext and continues: %+v, %v, %v", result, err, m.calls)
	}
	m = typedFixture()
	m.bulkErr = ErrNoResponse
	if _, err := walkTyped(m.transport(), WalkRequest{Root: "1.3.6.1.2.1.43"}, true, 10, time.Now); !errors.Is(err, ErrNoResponse) {
		t.Fatalf("a silent device ends the walk at once: %v", err)
	}
}

func TestTypedWalkRefusesAnAgentThatDoesNotAdvance(t *testing.T) {
	looping := walkTransport{getNext: func(oid string) (*gosnmp.SnmpPacket, error) {
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.43.5.1", Type: gosnmp.Integer, Value: 1}}}, nil
	}}
	first, err := walkTyped(looping, WalkRequest{Root: "1.3.6.1.2.1.43"}, false, 1, time.Now)
	if !errors.Is(err, errWalkNotIncreasing) || len(first.Values) != 1 {
		t.Fatalf("result = %+v, %v", first, err)
	}
	noSuch := walkTransport{getNext: func(string) (*gosnmp.SnmpPacket, error) {
		return &gosnmp.SnmpPacket{Error: gosnmp.NoSuchName}, nil
	}}
	if result, err := walkTyped(noSuch, WalkRequest{Root: "1.3.6.1.2.1.43"}, false, 1, time.Now); err != nil || !result.Complete {
		t.Fatalf("an SNMPv1 noSuchName ends the walk: %+v, %v", result, err)
	}
}

func TestTypedValuesKeepTheirTypeAndMarkOverflow(t *testing.T) {
	cases := []struct {
		pdu  gosnmp.SnmpPDU
		want Value
	}{
		{gosnmp.SnmpPDU{Name: ".1.1", Type: gosnmp.Counter64, Value: uint64(math.MaxUint64)}, Value{OID: "1.1", Type: TypeCounter64, Overflow: true}},
		{gosnmp.SnmpPDU{Name: ".1.2", Type: gosnmp.Counter64, Value: uint64(42)}, Value{OID: "1.2", Type: TypeCounter64, Int: 42}},
		{gosnmp.SnmpPDU{Name: ".1.3", Type: gosnmp.TimeTicks, Value: uint32(8640000)}, Value{OID: "1.3", Type: TypeTimeTicks, Int: 8640000}},
		{gosnmp.SnmpPDU{Name: ".1.4", Type: gosnmp.IPAddress, Value: "192.0.2.50"}, Value{OID: "1.4", Type: TypeIPAddress, Bytes: []byte("192.0.2.50")}},
		{gosnmp.SnmpPDU{Name: ".1.5", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.367.1.1"}, Value{OID: "1.5", Type: TypeOID, Bytes: []byte("1.3.6.1.4.1.367.1.1")}},
		{gosnmp.SnmpPDU{Name: ".1.6", Type: gosnmp.Gauge32, Value: uint(7)}, Value{OID: "1.6", Type: TypeGauge32, Int: 7}},
	}
	for _, c := range cases {
		got, ok := typedValue(c.pdu)
		if !ok || got.OID != c.want.OID || got.Type != c.want.Type || got.Int != c.want.Int || got.Overflow != c.want.Overflow ||
			string(got.Bytes) != string(c.want.Bytes) {
			t.Errorf("typedValue(%v) = %+v, %v", c.pdu, got, ok)
		}
	}
	if _, ok := typedValue(gosnmp.SnmpPDU{Name: ".1.7", Type: gosnmp.Null}); ok {
		t.Error("a null value is not evidence")
	}
}

type untypedSession struct{ pdus map[string][]PDU }

func (s untypedSession) Get(oids []string) ([]PDU, error) {
	var out []PDU
	for _, oid := range oids {
		for _, p := range s.pdus["get"] {
			if p.OID == oid {
				out = append(out, p)
			}
		}
	}
	return out, nil
}
func (s untypedSession) Walk(root string) ([]PDU, error) { return s.pdus[root], nil }
func (s untypedSession) Close() error                    { return nil }

func TestUntypedSessionsAnswerThroughTheSamePagedWalk(t *testing.T) {
	sess := untypedSession{pdus: map[string][]PDU{
		"1.3.6.1.2.1.43.11": {StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.2", "Cyan"), IntPDU("1.3.6.1.2.1.43.11.1.1.9.1.1", 40), OIDPDU("1.3.6.1.2.1.43.11.1.1.5.1.1", "1.3.6.1.2.1.43.11.1.1.5")},
		"get":               {IntPDU("1.3.6.1.2.1.1.3.0", 9000000000)},
	}}
	result, err := WalkUntyped(sess, WalkRequest{Root: "1.3.6.1.2.1.43.11", Limit: 2})
	if err != nil || !result.Cut || len(result.Values) != 2 || result.Values[0].Type != TypeOID || result.Values[1].Type != TypeOctetString {
		t.Fatalf("result = %+v, %v", result, err)
	}
	values, err := GetUntyped(sess, []string{"1.3.6.1.2.1.1.3.0"})
	if err != nil || len(values) != 1 || values[0].Type != TypeCounter64 || values[0].Int != 9000000000 {
		t.Fatalf("values = %+v, %v", values, err)
	}
	skipped := WalkValues(result.Values, WalkRequest{Root: "1.3.6.1.2.1.43.11", Skip: []string{"1.3.6.1.2.1.43.11.1.1.5"}})
	if !skipped.Complete || len(skipped.Values) != 1 || skipped.Values[0].OID != "1.3.6.1.2.1.43.11.1.1.6.1.2" {
		t.Fatalf("skipped = %+v", skipped)
	}
}

func serveMIB(t *testing.T, m *typedMIB, answers int) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		decoder := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Logger: gosnmp.NewLogger(nil)}
		for served := 0; ; served++ {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if answers >= 0 && served >= answers {
				continue
			}
			req, err := decoder.SnmpDecodePacket(buf[:n])
			if err != nil || len(req.Variables) == 0 {
				continue
			}
			resp := &gosnmp.SnmpPacket{Version: req.Version, Community: req.Community, RequestID: req.RequestID, PDUType: gosnmp.GetResponse}
			switch req.PDUType {
			case gosnmp.GetBulkRequest:
				resp.Variables = m.next(req.Variables[0].Name, int(req.MaxRepetitions)).Variables
			case gosnmp.GetNextRequest:
				resp.Variables = m.next(req.Variables[0].Name, 1).Variables
			default:
				for _, asked := range req.Variables {
					answer := gosnmp.SnmpPDU{Name: asked.Name, Type: gosnmp.NoSuchObject}
					for _, v := range m.vars {
						if v.Name == asked.Name {
							answer = v
						}
					}
					resp.Variables = append(resp.Variables, answer)
				}
			}
			out, err := resp.MarshalMsg()
			if err == nil {
				_, _ = conn.WriteTo(out, addr)
			}
		}
	}()
	return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

func TestSessionWalksTypedOverTheWire(t *testing.T) {
	port := serveMIB(t, typedFixture(), -1)
	sess, err := Dial(Config{Host: "127.0.0.1", Port: port, Version: V2c, Community: "public", Timeout: time.Second, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	result, err := sess.WalkTyped(WalkRequest{Root: "1.3.6.1.2.1.43", Pause: time.Millisecond, MaxRepetitions: 2,
		Timeout: 500 * time.Millisecond, Retries: 0, MaxTimeouts: 3})
	if err != nil || !result.Complete || len(result.Values) != 5 {
		t.Fatalf("result = %+v, %v", result, err)
	}
	if sess.client.Timeout != time.Second || sess.client.Retries != 1 {
		t.Fatalf("the walk must restore the session timeouts: %s %d", sess.client.Timeout, sess.client.Retries)
	}
	values, err := sess.GetTyped([]string{"1.3.6.1.2.1.43.11.1.1.9.1.1", "1.3.6.1.2.1.43.99.0"})
	if err != nil || len(values) != 1 || values[0].Int != 40 || values[0].Type != TypeInteger {
		t.Fatalf("values = %+v, %v", values, err)
	}
}

func TestSessionWalkReportsAPrinterThatStopsAnswering(t *testing.T) {
	port := serveMIB(t, typedFixture(), 1)
	sess, err := Dial(Config{Host: "127.0.0.1", Port: port, Version: V2c, Community: "public", Timeout: time.Second, Retries: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	result, err := sess.WalkTyped(WalkRequest{Root: "1.3.6.1.2.1.43", MaxRepetitions: 2, Timeout: 50 * time.Millisecond, MaxTimeouts: 2})
	if !errors.Is(err, ErrStoppedAnswering) || len(result.Values) != 2 || result.Cursor != "1.3.6.1.2.1.43.11.1.1.6.1.1" {
		t.Fatalf("result = %+v, %v", result, err)
	}
	silent := serveMIB(t, typedFixture(), 0)
	quiet, err := Dial(Config{Host: "127.0.0.1", Port: silent, Version: V1, Community: "public", Timeout: 50 * time.Millisecond, Retries: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = quiet.Close() }()
	if _, err := quiet.GetTyped([]string{"1.3.6.1.2.1.1.2.0"}); err == nil {
		t.Fatal("a silent printer must fail the get")
	}
	if _, err := quiet.WalkTyped(WalkRequest{Root: "1.3.6.1.2.1.43"}); !errors.Is(err, ErrNoResponse) {
		t.Fatalf("a printer that never answered stays silent: %v", err)
	}
}
