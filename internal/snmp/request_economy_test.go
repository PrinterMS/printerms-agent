package snmp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func suppliesWithStrategy(sess Session, manufacturer, strategy string) ([]Supply, SupplyCollectionSource, error) {
	return CollectSuppliesWithDefinitionsAndColorMode(sess, manufacturer, strategy, nil, nil, DeviceColorModeUnknown)
}

func TestSortedSuffixesOrdersArcsNumerically(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"1.10", "1.2", "1.1"}, []string{"1.1", "1.2", "1.10"}},
		{[]string{"2.1", "1.20", "1.3"}, []string{"1.3", "1.20", "2.1"}},
		{[]string{"1.1.1", "1.1", "1"}, []string{"1", "1.1", "1.1.1"}},
		{[]string{"1.b", "1.a", "1.2"}, []string{"1.2", "1.a", "1.b"}},
		{[]string{"10", "9", "100"}, []string{"9", "10", "100"}},
	}
	for _, tc := range cases {
		m := map[string]PDU{}
		for _, k := range tc.in {
			m[k] = PDU{}
		}
		if got := sortedSuffixes(m); !slices.Equal(got, tc.want) {
			t.Errorf("sortedSuffixes(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestTrackMarksSilentSessionAfterUniversalTimeout(t *testing.T) {
	s := &GoSNMPSession{}
	calls := 0
	timeout := func() (*gosnmp.SnmpPacket, error) {
		calls++
		return nil, errors.New("request timeout (after 1 retries)")
	}
	_, err := s.track(true, timeout)
	if !errors.Is(err, ErrNoResponse) {
		t.Fatalf("first timeout err = %v, want ErrNoResponse", err)
	}
	if _, err := s.track(true, timeout); !errors.Is(err, ErrNoResponse) || calls != 1 {
		t.Fatalf("second request err=%v calls=%d, want cached ErrNoResponse and no I/O", err, calls)
	}
	if _, err := s.Get([]string{"1.3.6.1.2.1.1.1.0"}); !errors.Is(err, ErrNoResponse) {
		t.Fatalf("Get on silent session = %v", err)
	}
	if _, err := s.Walk("1.3.6.1.2.1.1"); !errors.Is(err, ErrNoResponse) {
		t.Fatalf("Walk on silent session = %v", err)
	}
}

func TestTrackNetTimeoutCountsAsSilent(t *testing.T) {
	s := &GoSNMPSession{}
	if _, err := s.track(true, func() (*gosnmp.SnmpPacket, error) { return nil, timeoutErr{} }); !errors.Is(err, ErrNoResponse) {
		t.Fatalf("net timeout err = %v", err)
	}
}

func TestTrackTimeoutAfterAnswerIsOrdinaryFailure(t *testing.T) {
	s := &GoSNMPSession{}
	if _, err := s.track(true, func() (*gosnmp.SnmpPacket, error) {
		return &gosnmp.SnmpPacket{Error: gosnmp.GenErr}, nil
	}); err != nil {
		t.Fatal(err)
	}
	_, err := s.track(true, func() (*gosnmp.SnmpPacket, error) { return nil, errors.New("request timeout") })
	if err == nil || errors.Is(err, ErrNoResponse) || s.silentErr != nil {
		t.Fatalf("timeout after answer = %v (silent %v), want plain error", err, s.silentErr)
	}
}

func TestTrackKeepsNonTimeoutErrorsAndCancellation(t *testing.T) {
	s := &GoSNMPSession{}
	if _, err := s.track(true, func() (*gosnmp.SnmpPacket, error) { return nil, errors.New("decode failed") }); err == nil ||
		errors.Is(err, ErrNoResponse) {
		t.Fatalf("non-timeout err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled := &GoSNMPSession{client: &gosnmp.GoSNMP{Context: ctx}}
	_, err := cancelled.track(true, func() (*gosnmp.SnmpPacket, error) { return nil, errors.New("request timeout") })
	if errors.Is(err, ErrNoResponse) || cancelled.silentErr != nil {
		t.Fatalf("cancelled timeout marked silent: %v", err)
	}
	if got := cancelled.requestError(err); !errors.Is(got, context.Canceled) {
		t.Fatalf("requestError = %v, want context.Canceled", got)
	}
}

func TestWalkSubtreeSilentSessionOrCancellationDoesNotFallBack(t *testing.T) {
	for name, failure := range map[string]error{
		"no response": fmt.Errorf("%w: request timeout", ErrNoResponse),
		"cancelled":   fmt.Errorf("bulk: %w", context.Canceled),
		"deadline":    context.DeadlineExceeded,
	} {
		t.Run(name, func(t *testing.T) {
			bulk, next := 0, 0
			transport := walkTransport{
				getBulk: func(string, uint32) (*gosnmp.SnmpPacket, error) { bulk++; return nil, failure },
				getNext: func(string) (*gosnmp.SnmpPacket, error) { next++; return nil, failure },
			}
			if _, err := walkSubtree(transport, "1.3.6.1.2.1.43", true, 10); !errors.Is(err, failure) {
				t.Fatalf("err = %v, want %v", err, failure)
			}
			if bulk != 1 || next != 0 {
				t.Fatalf("bulk=%d next=%d, want exactly one GETBULK", bulk, next)
			}
		})
	}
}

func TestWalkSubtreeErrorStatusStillFallsBackToGetNext(t *testing.T) {
	next := 0
	transport := walkTransport{
		getBulk: func(string, uint32) (*gosnmp.SnmpPacket, error) {
			return &gosnmp.SnmpPacket{Error: gosnmp.GenErr}, nil
		},
		getNext: func(string) (*gosnmp.SnmpPacket, error) {
			next++
			name := ".1.3.6.1.5"
			if next > 1 {
				name = ".1.3.6.2"
			}
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{Name: name, Type: gosnmp.Integer, Value: 1}}}, nil
		},
	}
	if _, err := walkSubtree(transport, "1.3.6.1", true, 10); err != nil || next != 2 {
		t.Fatalf("err=%v next=%d, want GETNEXT fallback", err, next)
	}
}

type countingSession struct {
	fakeSession
	walkCalls map[string]int
}

func (c *countingSession) Walk(root string) ([]PDU, error) {
	c.walkCalls[root]++
	return c.fakeSession.Walk(root)
}

func TestSuppliesCollectionWalksColorantTableOnce(t *testing.T) {
	newSession := func() *countingSession {
		return &countingSession{
			fakeSession: fakeSession{walks: map[string][]PDU{
				OIDPrtMarkerColorantVal: {StrPDU(OIDPrtMarkerColorantVal+".1.1", "black")},
				prtMarkerSuppliesEntry: {
					StrPDU(supplyOID("6", "1.1"), "Black Toner"),
					IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 40),
					IntPDU(supplyOID("8", "1.1"), 100), IntPDU(supplyOID("7", "1.1"), 19),
				},
			}},
			walkCalls: map[string]int{},
		}
	}
	sess := newSession()
	if _, _, err := suppliesWithStrategy(sess, "HP", "builtin:auto"); err != nil {
		t.Fatal(err)
	}
	if got := sess.walkCalls[OIDPrtMarkerColorantVal]; got != 1 {
		t.Fatalf("colorant walks = %d, want 1", got)
	}
	plain := newSession()
	if _, err := CollectSupplies(plain); err != nil {
		t.Fatal(err)
	}
	if got := plain.walkCalls[OIDPrtMarkerColorantVal]; got != 1 {
		t.Fatalf("CollectSupplies colorant walks = %d, want 1", got)
	}
}
