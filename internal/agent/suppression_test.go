package agent

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type tierFakeSession struct {
	serial        string
	printerStatus int64
	lifeCount     int64
	tonerLevel    int64
	errorState    []byte
	statusFails   bool
}

func (f *tierFakeSession) Get(oids []string) ([]snmp.PDU, error) {
	if f.statusFails && len(oids) == 4 && oids[0] == snmp.OIDHrPrinterStatus {
		return nil, errors.New("status MIB unavailable")
	}
	var out []snmp.PDU
	for _, o := range oids {
		switch o {
		case snmp.OIDHrPrinterStatus:
			out = append(out, snmp.IntPDU(o, f.printerStatus))
		case snmp.OIDPrtGeneralSerialNumber:
			if f.serial != "" {
				out = append(out, snmp.StrPDU(o, f.serial))
			}
		case snmp.OIDHrPrinterDetectedErrorState:
			if f.errorState != nil {
				out = append(out, snmp.BytesPDU(o, f.errorState))
			}
		case snmp.OIDPrtMarkerLifeCount:
			out = append(out, snmp.IntPDU(o, f.lifeCount))
		case snmp.OIDPrtMarkerCounterUnit:
			out = append(out, snmp.IntPDU(o, 7))
		}
	}
	return out, nil
}

func TestMissedScheduledReadCatchesUpWhenPrinterReturns(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "RETURNED-1", host: "192.168.1.20"}
	a.devices[deviceKey("", d.serial)] = d
	online := false
	fake := &tierFakeSession{serial: d.serial, printerStatus: 3, lifeCount: 3210, tonerLevel: 64}
	a.dialFn = func(*device) (snmp.Session, error) {
		if !online {
			return nil, errors.New("printer is off")
		}
		return fake, nil
	}
	ctx := context.Background()

	a.pollCounters(ctx)
	a.pollSupplies(ctx)
	if !d.counterCatchupPending || !d.supplyCatchupPending {
		t.Fatalf("failed scheduled reads were not kept pending: counter=%v supply=%v",
			d.counterCatchupPending, d.supplyCatchupPending)
	}

	online = true
	a.pollStatusFor(ctx, []*device{d}, false)
	if d.counterCatchupPending || d.supplyCatchupPending {
		t.Fatalf("successful catch-up did not clear pending state: counter=%v supply=%v",
			d.counterCatchupPending, d.supplyCatchupPending)
	}
	if got := batchesOfKind(t, a, proto.KindCounters); len(got) != 1 {
		t.Fatalf("counter catch-up batches = %d, want 1", len(got))
	}
	if got := batchesOfKind(t, a, proto.KindSupplies); len(got) != 1 {
		t.Fatalf("supply catch-up batches = %d, want 1", len(got))
	}
}

func TestMissedScheduledReadCatchesUpAfterIdentityProofWhenStatusMIBFails(t *testing.T) {
	a := newTestAgent(t)
	d := &device{
		serial: "RETURNED-NO-STATUS", host: "192.168.1.22",
		counterCatchupPending: true, supplyCatchupPending: true,
	}
	fake := &tierFakeSession{
		serial: d.serial, lifeCount: 6543, tonerLevel: 71, statusFails: true,
	}
	a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }

	a.pollStatusFor(context.Background(), []*device{d}, false)

	if d.counterCatchupPending || d.supplyCatchupPending {
		t.Fatalf("identity-proven catch-up remained pending: counter=%v supply=%v",
			d.counterCatchupPending, d.supplyCatchupPending)
	}
	if got := batchesOfKind(t, a, proto.KindCounters); len(got) != 1 {
		t.Fatalf("counter catch-up batches = %d, want 1", len(got))
	}
	if got := batchesOfKind(t, a, proto.KindSupplies); len(got) != 1 {
		t.Fatalf("supply catch-up batches = %d, want 1", len(got))
	}
	if got := batchesOfKind(t, a, proto.KindStatus); len(got) != 0 {
		t.Fatalf("failed status collector queued %d status batches", len(got))
	}
}

func TestIdentityMismatchRejectsSupplyAndStatusTelemetry(t *testing.T) {
	a := newTestAgent(t)
	fake := &tierFakeSession{
		serial: "DIFFERENT-PRINTER", printerStatus: 3, lifeCount: 9999, tonerLevel: 100,
	}
	a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }
	d := &device{serial: "EXPECTED-PRINTER", manufacturer: "", host: "192.168.1.21"}

	a.pollSuppliesFor(context.Background(), []*device{d}, true)
	a.pollStatusFor(context.Background(), []*device{d}, true)
	if got := queuedBatches(t, a); len(got) != 0 {
		t.Fatalf("identity-mismatched telemetry was queued: %+v", got)
	}
}

func (f *tierFakeSession) Walk(root string) ([]snmp.PDU, error) {
	if root == "1.3.6.1.2.1.43.11.1.1" {
		return []snmp.PDU{
			snmp.StrPDU(snmp.ColSuppliesDescription+".1.1", "Black Toner"),
			snmp.IntPDU(snmp.ColSuppliesLevel+".1.1", f.tonerLevel),
			snmp.IntPDU(snmp.ColSuppliesMaxCapacity+".1.1", 100),
		}, nil
	}
	return nil, nil
}
func (f *tierFakeSession) Close() error { return nil }

func batchesOfKind(t *testing.T, a *Agent, kind string) []proto.TelemetryBatch {
	t.Helper()
	var out []proto.TelemetryBatch
	for _, b := range queuedBatches(t, a) {
		if b.Kind == kind {
			out = append(out, b)
		}
	}
	return out
}

// ADR-0072
func TestPollStatusDeltaSuppression(t *testing.T) {
	a := newTestAgent(t)
	fake := &tierFakeSession{serial: "SUP-1", printerStatus: 3, lifeCount: 1000}
	a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }
	d := &device{serial: "SUP-1", host: "192.168.1.10"}
	devs := []*device{d}
	ctx := context.Background()

	a.pollStatusFor(ctx, devs, false)
	a.pollStatusFor(ctx, devs, false)
	got := batchesOfKind(t, a, proto.KindStatus)
	if len(got) != 1 {
		t.Fatalf("unchanged status polled twice: %d batches queued, want 1", len(got))
	}
	if state := got[0].Statuses[0].DeviceStatus; state != "" {
		t.Fatalf("operational state uploaded: device_status=%q, want empty", state)
	}

	fake.lifeCount = 2000
	a.pollStatusFor(ctx, devs, false)
	if got := batchesOfKind(t, a, proto.KindStatus); len(got) != 1 {
		t.Fatalf("page-count-only change re-uploaded status: %d batches, want 1", len(got))
	}

	fake.printerStatus = 4
	a.pollStatusFor(ctx, devs, false)
	fake.printerStatus = 5
	a.pollStatusFor(ctx, devs, false)
	if got := batchesOfKind(t, a, proto.KindStatus); len(got) != 1 {
		t.Fatalf("operational state flip re-uploaded status: %d batches, want 1", len(got))
	}

	fake.errorState = []byte{0x04}
	a.pollStatusFor(ctx, devs, false)
	got = batchesOfKind(t, a, proto.KindStatus)
	if len(got) != 2 {
		t.Fatalf("fault was suppressed: %d batches, want 2", len(got))
	}
	if bits := got[1].Statuses[0].ErrorBits; bits == "" {
		t.Fatal("fault snapshot carries no error bits")
	}

	d.lastStatusSent = time.Now().Add(-statusResendInterval - time.Minute)
	a.pollStatusFor(ctx, devs, false)
	if got := batchesOfKind(t, a, proto.KindStatus); len(got) != 3 {
		t.Fatalf("keepalive resend did not fire: %d batches, want 3", len(got))
	}
}

// ADR-0072
func TestPollSuppliesDeltaSuppressionAndForce(t *testing.T) {
	a := newTestAgent(t)
	fake := &tierFakeSession{serial: "SUP-2", printerStatus: 3, tonerLevel: 80}
	a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }
	d := &device{serial: "SUP-2", host: "192.168.1.11"}
	devs := []*device{d}
	ctx := context.Background()

	a.pollSuppliesFor(ctx, devs, false)
	a.pollSuppliesFor(ctx, devs, false)
	if got := batchesOfKind(t, a, proto.KindSupplies); len(got) != 1 {
		t.Fatalf("unchanged supplies polled twice: %d batches, want 1", len(got))
	}

	if answered := a.pollSuppliesFor(ctx, devs, true); len(answered) != 1 {
		t.Fatalf("forced supplies poll answered %d devices, want 1", len(answered))
	}
	if got := batchesOfKind(t, a, proto.KindSupplies); len(got) != 2 {
		t.Fatalf("forced supplies poll was suppressed: %d batches, want 2", len(got))
	}

	fake.tonerLevel = 42
	a.pollSuppliesFor(ctx, devs, false)
	got := batchesOfKind(t, a, proto.KindSupplies)
	if len(got) != 3 {
		t.Fatalf("supply level change was suppressed: %d batches, want 3", len(got))
	}
	for _, b := range got {
		for _, r := range b.Supplies {
			if r.CapturedAt.IsZero() {
				t.Fatal("uploaded supply reading lost its capture time (fingerprint must not mutate the batch)")
			}
		}
	}
}

func TestScheduledSupplyPollAlwaysCommitsFreshSnapshot(t *testing.T) {
	a := newTestAgent(t)
	fake := &tierFakeSession{serial: "SUP-SCHEDULED", printerStatus: 3, tonerLevel: 80}
	a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }
	d := &device{serial: "SUP-SCHEDULED", host: "192.168.1.12"}
	a.devices[deviceKey("", d.serial)] = d

	a.pollSuppliesFor(context.Background(), []*device{d}, true)
	a.pollSupplies(context.Background())

	if got := batchesOfKind(t, a, proto.KindSupplies); len(got) != 2 {
		t.Fatalf("scheduled unchanged toner snapshot queued %d batches, want 2", len(got))
	}
	if d.supplyCatchupPending {
		t.Fatal("successful scheduled toner snapshot was incorrectly left overdue")
	}
}

func TestEnqueueFailureDoesNotCommitPollingState(t *testing.T) {
	a := newTestAgent(t)
	fake := &tierFakeSession{printerStatus: 3, lifeCount: 1234, tonerLevel: 64}
	a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }
	d := &device{
		serial: "QUEUE-FAIL-1", host: "192.168.1.30",
		counterCatchupPending: true, supplyCatchupPending: true,
	}
	if err := a.queue.Close(); err != nil {
		t.Fatalf("close queue: %v", err)
	}

	if answered := a.pollCountersFor(context.Background(), []*device{d}, true); len(answered) != 0 {
		t.Fatalf("counter poll reported %d durable answers after enqueue failure", len(answered))
	}
	if answered := a.pollSuppliesFor(context.Background(), []*device{d}, true); len(answered) != 0 {
		t.Fatalf("supply poll reported %d durable answers after enqueue failure", len(answered))
	}
	a.pollStatusFor(context.Background(), []*device{d}, true)

	if !d.counterCatchupPending || !d.supplyCatchupPending {
		t.Fatalf("enqueue failure cleared catch-up state: counter=%v supply=%v",
			d.counterCatchupPending, d.supplyCatchupPending)
	}
	if d.lastTotal != nil || d.lastSupplyFP != "" || d.lastStatusFP != "" {
		t.Fatalf("enqueue failure committed suppression/baseline state: total=%v supply=%q status=%q",
			d.lastTotal, d.lastSupplyFP, d.lastStatusFP)
	}
}

func TestErrorStatusUsesReservedOutboxCapacity(t *testing.T) {
	a := newTestAgent(t)
	generalItems := make([]queue.Item, generalOutboxMaxBatches)
	for i := range generalItems {
		generalItems[i] = queue.Item{BatchID: fmt.Sprintf("general-%04d", i), Payload: []byte("{}")}
	}
	generalLimits := queue.Limits{MaxBatches: generalOutboxMaxBatches, MaxBytes: generalOutboxMaxBytes}
	if err := a.queue.EnqueueMany(generalItems, generalLimits); err != nil {
		t.Fatalf("fill general outbox capacity: %v", err)
	}
	health := a.heartbeatHealth()
	if health.OutboxCapacityReached == nil || !*health.OutboxCapacityReached {
		t.Fatal("queue health did not warn when ordinary admission reached its limit")
	}

	fault := proto.TelemetryBatch{
		Kind: proto.KindStatus, BatchID: a.newBatchID(), CapturedAt: time.Now().UTC(),
		Statuses: []proto.DeviceStatus{{
			Device: proto.DeviceRef{Serial: "FAULT-RESERVE-1"}, CapturedAt: time.Now().UTC(),
			DeviceStatus: "stopped", ErrorBits: "serviceRequested",
		}},
	}
	if !a.enqueue(fault) {
		t.Fatal("transient fault evidence could not use the reserved durable capacity")
	}

	total := int64(1)
	ordinary := proto.TelemetryBatch{
		Kind: proto.KindCounters, BatchID: a.newBatchID(), CapturedAt: time.Now().UTC(),
		Counters: []proto.CounterReading{{
			Device: proto.DeviceRef{Serial: "COUNTER-RESERVE-1"}, CapturedAt: time.Now().UTC(),
			Total: &total, TotalUnit: proto.CounterUnitImpressions, TotalIsMono: true,
		}},
	}
	if a.enqueue(ordinary) {
		t.Fatal("ordinary telemetry consumed the fault-only reserve")
	}
	stats, err := a.queue.Stats()
	if err != nil || stats.TotalBatches() != generalOutboxMaxBatches+1 {
		t.Fatalf("reserved outbox stats = %+v, %v", stats, err)
	}
}
