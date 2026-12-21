package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type countingSession struct {
	answers map[string]string
	err     error
	calls   [][]string
}

func (s *countingSession) Get(oids []string) ([]snmp.PDU, error) {
	s.calls = append(s.calls, oids)
	if s.err != nil {
		return nil, s.err
	}
	var out []snmp.PDU
	for _, oid := range oids {
		if value, ok := s.answers[oid]; ok {
			out = append(out, snmp.StrPDU(oid, value))
		}
	}
	return out, nil
}

func (s *countingSession) Walk(root string) ([]snmp.PDU, error) {
	s.calls = append(s.calls, []string{root})
	return nil, s.err
}

func (s *countingSession) Close() error { return nil }

func TestProveIdentityStopsAfterOneSilentLookup(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "RICOH-1", host: "192.0.2.10", manufacturer: "Ricoh"}
	sess := &countingSession{err: fmt.Errorf("get: %w", snmp.ErrNoResponse)}
	plan := collectorPlan{serialOIDs: []string{"1.3.6.1.4.1.99.1.0"}}
	if got := a.proveIdentity(sess, d, plan); got != identityUnreadable {
		t.Fatalf("proveIdentity() = %v, want unreadable", got)
	}
	if len(sess.calls) != 1 {
		t.Fatalf("silent printer cost %d requests, want 1: %v", len(sess.calls), sess.calls)
	}
}

func TestProveIdentityTriesRememberedSourceFirst(t *testing.T) {
	a := newTestAgent(t)
	vendorOIDs := snmp.VendorSerialOIDs("Ricoh")
	d := &device{serial: "RICOH-2", host: "192.0.2.11", manufacturer: "Ricoh", serialSource: serialSourceVendorOIDs}
	sess := &countingSession{answers: map[string]string{vendorOIDs[0]: "RICOH-2"}}
	if got := a.proveIdentity(sess, d, collectorPlan{}); got != identityProven {
		t.Fatalf("proveIdentity() = %v, want proven", got)
	}
	if len(sess.calls) != 1 || len(sess.calls[0]) != 1 || sess.calls[0][0] != vendorOIDs[0] {
		t.Fatalf("requests = %v, want only the vendor serial lookup", sess.calls)
	}
	if d.serialSource != serialSourceVendorOIDs {
		t.Fatalf("serialSource = %d", d.serialSource)
	}
}

func TestProveIdentityFallsThroughAndRemembersNewSource(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "SER-3", host: "192.0.2.12", manufacturer: "Ricoh", serialSource: serialSourceVendorOIDs}
	sess := &countingSession{answers: map[string]string{snmp.OIDPrtGeneralSerialNumber: "SER-3"}}
	if got := a.proveIdentity(sess, d, collectorPlan{}); got != identityProven {
		t.Fatalf("proveIdentity() = %v, want proven", got)
	}
	if len(sess.calls) != 2 || sess.calls[1][0] != snmp.OIDPrtGeneralSerialNumber {
		t.Fatalf("requests = %v, want vendor lookup then prtGeneralSerialNumber", sess.calls)
	}
	if d.serialSource != serialSourcePrtGeneral {
		t.Fatalf("serialSource = %d, want prtGeneral", d.serialSource)
	}
}

func TestProveIdentityMismatchIsNeverAttributed(t *testing.T) {
	a := newTestAgent(t)
	vendorOIDs := snmp.VendorSerialOIDs("Ricoh")
	for _, source := range []uint8{serialSourceUnknown, serialSourceVendorOIDs} {
		d := &device{serial: "EXPECTED", host: "192.0.2.13", manufacturer: "Ricoh", serialSource: source}
		sess := &countingSession{answers: map[string]string{
			snmp.OIDPrtGeneralSerialNumber: "OTHER", vendorOIDs[0]: "OTHER",
		}}
		if got := a.proveIdentity(sess, d, collectorPlan{}); got != identityMismatch {
			t.Fatalf("source %d: proveIdentity() = %v, want mismatch", source, got)
		}
		if d.serialSource != source {
			t.Fatalf("mismatch changed serialSource %d -> %d", source, d.serialSource)
		}
	}
}

func refusedIPP() error {
	return fmt.Errorf("IPP query failed: %w", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED})
}

func TestRefusedIPPIsNotRetriedOnNextStatusPoll(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "SNMP-ONLY", host: "192.0.2.20"}
	a.dialFn = func(*device) (snmp.Session, error) { return &tierFakeSession{serial: d.serial, printerStatus: 3}, nil }
	calls := 0
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		calls++
		return printeripp.Snapshot{}, refusedIPP()
	}
	a.pollStatusFor(context.Background(), []*device{d}, true)
	a.pollStatusFor(context.Background(), []*device{d}, true)
	if calls != 1 {
		t.Fatalf("IPP queried %d times within the backoff, want 1", calls)
	}
	if !d.ippRetryAfter.After(time.Now().Add(5 * time.Hour)) {
		t.Fatalf("ippRetryAfter = %v, want about 6h ahead", d.ippRetryAfter)
	}
}

func TestIPPBackoffExpiresAndSuccessClearsIt(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "SER-IPP", host: "192.0.2.21", ippRetryAfter: time.Now().Add(-time.Minute)}
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: d.serial}, nil
	}
	if _, err := a.queryIPP(context.Background(), d, nil); err != nil {
		t.Fatalf("queryIPP() error = %v", err)
	}
	if !d.ippRetryAfter.IsZero() {
		t.Fatalf("success left ippRetryAfter = %v", d.ippRetryAfter)
	}
}

func TestIPPProtocolErrorDoesNotStartBackoff(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "SER-BAD", host: "192.0.2.22"}
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{}, errors.New("malformed IPP attribute")
	}
	_, _ = a.queryStatusIPP(context.Background(), d)
	if !d.ippRetryAfter.IsZero() {
		t.Fatalf("protocol error started a backoff until %v", d.ippRetryAfter)
	}
}

func TestIPPIdentityDeviceAlwaysQueriesIPP(t *testing.T) {
	a := newTestAgent(t)
	d := &device{
		serial: "IPP-ID", host: "192.0.2.23", identitySource: discovery.IdentitySourceIPP,
		ippRetryAfter: time.Now().Add(time.Hour),
	}
	calls := 0
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		calls++
		return printeripp.Snapshot{}, refusedIPP()
	}
	_, _ = a.queryStatusIPP(context.Background(), d)
	_, _ = a.queryStatusIPP(context.Background(), d)
	if calls != 2 {
		t.Fatalf("IPP-identity device queried %d times, want 2", calls)
	}
}

func TestCounterWriteBackKeepsNewestBaseline(t *testing.T) {
	d := &device{serial: "WB-1", counterCatchupPending: true}
	newestTotal, olderTotal := int64(200), int64(100)
	newest := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	older := newest.Add(-time.Minute)
	reading := func(at time.Time, total *int64) *counterPollResult {
		return &counterPollResult{device: d, fp: at.String(),
			reading: proto.CounterReading{CapturedAt: at, Total: total, TotalUnit: proto.CounterUnitImpressions}}
	}
	if !applyCounterWriteBack(reading(newest, &newestTotal)) {
		t.Fatal("the newest write-back was not applied")
	}
	d.counterCatchupPending = true
	if applyCounterWriteBack(reading(older, &olderTotal)) {
		t.Fatal("an older write-back replaced the newer baseline")
	}
	if d.lastTotal == nil || *d.lastTotal != newestTotal || !d.lastCounterAt.Equal(newest) || d.lastCounterFP != newest.String() {
		t.Fatalf("baseline = %v at %v, want %d at %v", d.lastTotal, d.lastCounterAt, newestTotal, newest)
	}
	if d.counterCatchupPending {
		t.Fatal("the pending flag must clear on every write-back")
	}
}
