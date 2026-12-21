package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"path/filepath"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func newTestAgent(t *testing.T) *Agent {
	t.Helper()
	q, err := queue.Open(filepath.Join(t.TempDir(), "outbox.db"))
	if err != nil {
		t.Fatalf("open queue: %v", err)
	}
	t.Cleanup(func() { _ = q.Close() })
	var n int
	return &Agent{
		queue:      q,
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		devices:    map[string]*device{},
		reconfigCh: make(chan struct{}),
		wake:       make(chan struct{}, 1),
		newBatchID: func() string { n++; return fmt.Sprintf("b%d", n) },
	}
}

func queuedBatches(t *testing.T, a *Agent) []proto.TelemetryBatch {
	t.Helper()
	items, err := a.queue.PendingBytes(100, math.MaxInt64)
	if err != nil {
		t.Fatalf("read queue: %v", err)
	}
	out := make([]proto.TelemetryBatch, 0, len(items))
	for _, it := range items {
		var b proto.TelemetryBatch
		if err := json.Unmarshal(it.Payload, &b); err != nil {
			t.Fatalf("decode queued batch: %v", err)
		}
		out = append(out, b)
	}
	return out
}

func TestPrimeDevicesPopulatesAndMarksPrimed(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(d *device) (snmp.Session, error) {
		return &serialFakeSession{serial: d.serial, total: 123456}, nil
	}

	d := &device{serial: "3201XB52790", host: "192.168.100.100"}
	a.devices[d.serial] = d

	a.primeDevices(context.Background(), []*device{d})

	if !d.primed {
		t.Fatal("a reachable device that returned a counter must be marked primed")
	}
	var counter *proto.CounterReading
	for _, b := range queuedBatches(t, a) {
		if b.Kind == proto.KindCounters && len(b.Counters) == 1 {
			counter = &b.Counters[0]
		}
	}
	if counter == nil {
		t.Fatal("expected a counters batch to be enqueued for the primed device")
	} else if counter.Device.Serial != d.serial {
		t.Fatalf("counter serial = %q, want %q", counter.Device.Serial, d.serial)
	} else if counter.Total == nil || *counter.Total != 123456 {
		t.Fatalf("counter total = %v, want 123456", counter.Total)
	}
}

func TestPrimeDevicesUnreachableStaysUnprimed(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("host offline") }

	d := &device{serial: "OFFLINE-1"}
	a.devices[d.serial] = d

	a.primeDevices(context.Background(), []*device{d})

	if d.primed {
		t.Fatal("a device that never answered must stay unprimed so it is retried")
	}
	if got := queuedBatches(t, a); len(got) != 0 {
		t.Fatalf("expected no batches enqueued for an unreachable device, got %d", len(got))
	}
}

func TestPrimeDevicesErrorsOnlyDoesNotCollectCountersOrSupplies(t *testing.T) {
	a := newTestAgent(t)
	a.collectionPolicy = collectionPolicy{countersDisabled: true, suppliesDisabled: true}
	d := &device{serial: "ERRORS-ONLY", host: "192.168.100.101"}
	a.dialFn = func(*device) (snmp.Session, error) {
		return &tierFakeSession{serial: d.serial, printerStatus: 3, lifeCount: 999, tonerLevel: 80}, nil
	}

	a.primeDevices(context.Background(), []*device{d})

	if !d.primed {
		t.Fatal("errors-only device was not marked primed after its forced status collection")
	}
	statusFound := false
	for _, batch := range queuedBatches(t, a) {
		if batch.Kind == proto.KindCounters || batch.Kind == proto.KindSupplies {
			t.Fatalf("disabled telemetry tier was queued: %s", batch.Kind)
		}
		if batch.Kind == proto.KindStatus {
			statusFound = true
			if len(batch.Statuses) != 1 || batch.Statuses[0].PageCountTotal != nil {
				t.Fatalf("errors-only status leaked a counter: %+v", batch.Statuses)
			}
		}
	}
	if !statusFound {
		t.Fatal("errors-only priming did not queue printer status")
	}
}
