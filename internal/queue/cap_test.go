package queue

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"testing"
)

func TestEnqueueManyIsAtomicAtCapacity(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "outbox.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = q.Close() }()

	const capacity = 10
	for i := 0; i < 8; i++ {
		if err := q.enqueue(fmt.Sprintf("c%d", i), []byte(`{"kind":"counters"}`), Limits{MaxBatches: capacity}); err != nil {
			t.Fatalf("enqueue counters: %v", err)
		}
	}
	items := []Item{
		{BatchID: "split-left", Payload: []byte(`{"kind":"status","part":1}`)},
		{BatchID: "split-right", Payload: []byte(`{"kind":"status","part":2}`)},
		{BatchID: "split-third", Payload: []byte(`{"kind":"status","part":3}`)},
	}
	if err := q.EnqueueMany(items, Limits{MaxBatches: capacity}); !errors.Is(err, ErrCapacity) {
		t.Fatalf("EnqueueMany error = %v, want ErrCapacity", err)
	}

	n, _ := q.pendingLen()
	if n != 8 {
		t.Fatalf("outbox size = %d, want original 8", n)
	}
	pending, err := q.PendingBytes(0, math.MaxInt64)
	if err != nil || len(pending) != 8 {
		t.Fatalf("pending after failed atomic enqueue = %+v, %v", pending, err)
	}
	for _, item := range pending {
		if item.BatchID == "split-left" || item.BatchID == "split-right" || item.BatchID == "split-third" {
			t.Fatalf("partial logical batch was persisted: %+v", pending)
		}
	}
}
