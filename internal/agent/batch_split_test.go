package agent

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
)

func TestSplitSupplyBatchPreservesDeviceSnapshots(t *testing.T) {
	var supplies []proto.SupplyReading
	for i := 0; i < 5; i++ {
		supplies = append(supplies, proto.SupplyReading{Device: proto.DeviceRef{Serial: "A"}, SupplyName: fmt.Sprintf("A-%d", i)})
	}
	for i := 0; i < 2; i++ {
		supplies = append(supplies, proto.SupplyReading{Device: proto.DeviceRef{Serial: "B"}, SupplyName: fmt.Sprintf("B-%d", i)})
	}
	left, right, ok := splitTelemetryBatch(proto.TelemetryBatch{BatchID: "b1", Kind: proto.KindSupplies, Supplies: supplies})
	if !ok || len(left.Supplies) != 5 || len(right.Supplies) != 2 {
		t.Fatalf("device snapshot was split: ok=%v left=%d right=%d", ok, len(left.Supplies), len(right.Supplies))
	}
	if _, _, ok := splitTelemetryBatch(proto.TelemetryBatch{BatchID: "b2", Kind: proto.KindSupplies, Supplies: supplies[:5]}); ok {
		t.Fatal("single-device supply snapshot must not be split")
	}
}

func TestEnqueueSplitsByteOversizeStatusBatch(t *testing.T) {
	a := newTestAgent(t)
	batch := buildOversizeStatusBatch()
	if !a.enqueue(batch) {
		t.Fatal("large valid status batch was not durably split and queued")
	}
	items, err := a.queue.PendingBytes(0, math.MaxInt64)
	if err != nil {
		t.Fatalf("read queue: %v", err)
	}
	if len(items) < 2 {
		t.Fatalf("oversize status batch produced %d queue item, want multiple", len(items))
	}
	for _, item := range items {
		if len(item.Payload) > maxQueuedPayloadBytes {
			t.Fatalf("split payload has %d bytes, max %d", len(item.Payload), maxQueuedPayloadBytes)
		}
	}
}

func TestOversizeLogicalBatchIsAllOrNothingAtOutboxCapacity(t *testing.T) {
	a := newTestAgent(t)
	items, err := a.prepareQueueItems(buildOversizeStatusBatch())
	if err != nil || len(items) < 2 {
		t.Fatalf("prepareQueueItems() = %d items, %v", len(items), err)
	}
	if err := a.queue.EnqueueMany(items, queue.Limits{MaxBatches: len(items) - 1}); !errors.Is(err, queue.ErrCapacity) {
		t.Fatalf("EnqueueMany error = %v, want ErrCapacity", err)
	}
	if pending, err := a.queue.PendingBytes(0, math.MaxInt64); err != nil || len(pending) != 0 {
		t.Fatalf("partial split batch persisted: %+v, %v", pending, err)
	}
}

func buildOversizeStatusBatch() proto.TelemetryBatch {
	description := strings.Repeat("x", 240)
	statuses := make([]proto.DeviceStatus, 1000)
	for i := range statuses {
		statuses[i].Device.Serial = fmt.Sprintf("SERIAL-%04d", i)
		statuses[i].CapturedAt = time.Now()
		for j := 0; j < 16; j++ {
			statuses[i].Alerts = append(statuses[i].Alerts, proto.StatusAlert{
				Index: fmt.Sprintf("1.%d", j), Severity: 4, Code: int32(500 + j), Description: description,
			})
		}
	}
	return proto.TelemetryBatch{BatchID: "large", Kind: proto.KindStatus, Statuses: statuses}
}

func TestEnqueueDropsOnlyTheInvalidDeviceRecord(t *testing.T) {
	a := newTestAgent(t)
	total := int64(100)
	now := time.Now()
	batch := proto.TelemetryBatch{BatchID: "mixed", Kind: proto.KindCounters, CapturedAt: now, Counters: []proto.CounterReading{
		{Device: proto.DeviceRef{Serial: "GOOD-1"}, CapturedAt: now, Total: &total},
		{Device: proto.DeviceRef{Serial: "BAD\x01"}, CapturedAt: now, Total: &total},
		{Device: proto.DeviceRef{Serial: "GOOD-2"}, CapturedAt: now, Total: &total},
	}}
	if !a.enqueue(batch) {
		t.Fatal("batch with one bad device record was not queued")
	}
	items, err := a.queue.PendingBytes(0, math.MaxInt64)
	if err != nil || len(items) != 1 {
		t.Fatalf("pending = %d, %v", len(items), err)
	}
	payload := string(items[0].Payload)
	if !strings.Contains(payload, "GOOD-1") || !strings.Contains(payload, "GOOD-2") || strings.Contains(payload, "BAD") {
		t.Fatalf("queued payload kept the wrong records: %s", payload)
	}
}
