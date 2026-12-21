package queue

import (
	"errors"
	"math"
	"path/filepath"
	"testing"
)

func TestEvidenceHasItsOwnCapInsideTheSharedOne(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "outbox.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	own, shared := Limits{MaxBatches: 2, MaxBytes: 1 << 20}, Limits{MaxBatches: 3, MaxBytes: 1 << 20}
	for _, id := range []string{"e1", "e2"} {
		if err := q.EnqueueEvidence([]Item{{BatchID: id, Payload: []byte(`{"e":1}`)}}, own, shared); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.EnqueueEvidence([]Item{{BatchID: "e3", Payload: []byte(`{}`)}}, own, shared); !errors.Is(err, ErrCapacity) {
		t.Fatalf("own cap = %v", err)
	}
	if err := q.EnqueueEvidence([]Item{{BatchID: "e1", Payload: []byte(`{"e":2}`)}}, own, shared); err != nil {
		t.Fatalf("re-enqueue is idempotent: %v", err)
	}
	if err := q.EnqueueMany([]Item{{BatchID: "c1", Payload: []byte(`{"c":1}`)}, {BatchID: "c2", Payload: []byte(`{"c":2}`)}}, Limits{MaxBatches: 2}); err != nil {
		t.Fatalf("counters are never blocked by evidence: %v", err)
	}
	if err := q.EnqueueEvidence([]Item{{BatchID: "e1", Payload: []byte(`{"e":3}`)}}, Limits{MaxBatches: 5}, shared); !errors.Is(err, ErrCapacity) {
		t.Fatalf("shared cap = %v", err)
	}
	if err := q.EnqueueEvidence(nil, own, shared); err == nil {
		t.Fatal("an empty batch is refused")
	}
	if err := q.EnqueueEvidence([]Item{{BatchID: "x", Payload: []byte(`{}`)}}, Limits{MaxBatches: -1}, shared); err == nil {
		t.Fatal("negative limits are refused")
	}
	items, err := q.PendingEvidence(1, math.MaxInt64)
	if err != nil || len(items) != 1 || items[0].BatchID != "e1" || string(items[0].Payload) != `{"e":2}` {
		t.Fatalf("items = %+v, %v", items, err)
	}
	if stats, _ := q.Stats(); stats.PendingBatches != 2 {
		t.Fatalf("evidence stays out of the counter stats: %+v", stats)
	}
	if err := q.AckEvidence([]string{"e1"}); err != nil {
		t.Fatal(err)
	}
	if batches, bytes, err := q.EvidenceStats(); err != nil || batches != 1 || bytes == 0 {
		t.Fatalf("stats = %d %d %v", batches, bytes, err)
	}
	if purged, err := q.PurgeEvidence(); err != nil || purged != 1 {
		t.Fatalf("purged = %d %v", purged, err)
	}
	if items, _ := q.PendingEvidence(0, math.MaxInt64); len(items) != 0 {
		t.Fatalf("purge leaves nothing: %+v", items)
	}
	if purged, err := q.PurgeEvidence(); err != nil || purged != 0 || q.AckEvidence([]string{"e2"}) != nil {
		t.Fatalf("a second purge is a no-op: %d %v", purged, err)
	}
	if pending, _ := q.PendingBytes(0, math.MaxInt64); len(pending) != 2 {
		t.Fatalf("purge never touches counters: %+v", pending)
	}
}
