package queue

import (
	"errors"
	"math"
	"path/filepath"
	"testing"
)

func TestQueueRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox.db")
	q, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if err := q.enqueue("b1", []byte(`{"x":1}`), Limits{}); err != nil {
		t.Fatalf("Enqueue b1: %v", err)
	}
	if err := q.enqueue("b2", []byte(`{"x":2}`), Limits{}); err != nil {
		t.Fatalf("Enqueue b2: %v", err)
	}
	if err := q.enqueue("b1", []byte(`{"x":1,"v":2}`), Limits{}); err != nil {
		t.Fatalf("re-enqueue b1: %v", err)
	}

	if n, _ := q.pendingLen(); n != 2 {
		t.Fatalf("Len = %d, want 2", n)
	}
	items, err := q.PendingBytes(0, math.MaxInt64)
	if err != nil {
		t.Fatalf("PendingBytes: %v", err)
	}
	if len(items) != 2 || items[0].BatchID != "b1" || string(items[0].Payload) != `{"x":1,"v":2}` {
		t.Fatalf("pending items wrong: %+v", items)
	}

	if one, _ := q.PendingBytes(1, math.MaxInt64); len(one) != 1 {
		t.Fatalf("PendingBytes(1) = %d, want 1", len(one))
	}

	if err := q.AckMany([]string{"b1"}); err != nil {
		t.Fatalf("Ack: %v", err)
	}
	if n, _ := q.pendingLen(); n != 1 {
		t.Fatalf("after ack Len = %d, want 1", n)
	}
	if err := q.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	q2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = q2.Close() }()
	items, _ = q2.PendingBytes(0, math.MaxInt64)
	if len(items) != 1 || items[0].BatchID != "b2" {
		t.Fatalf("after reopen want [b2], got %+v", items)
	}
}

func TestEnqueueRequiresID(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "o.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = q.Close() }()
	if err := q.enqueue("", []byte(`{}`), Limits{}); err == nil {
		t.Fatal("expected error for empty batch id")
	}
}

func TestQueueRefusesCapacityWithoutDeletingUnacknowledgedTelemetry(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "priority.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = q.Close() }()
	for _, item := range []struct {
		id, kind string
	}{{"1", "counters"}, {"2", "status"}} {
		payload := []byte(`{"kind":"` + item.kind + `"}`)
		if err := q.enqueue(item.id, payload, Limits{MaxBatches: 2}); err != nil {
			t.Fatalf("Enqueue %s: %v", item.kind, err)
		}
	}
	if err := q.enqueue("3", []byte(`{"kind":"capabilities"}`), Limits{MaxBatches: 2}); !errors.Is(err, ErrCapacity) {
		t.Fatalf("Enqueue beyond capacity error = %v, want ErrCapacity", err)
	}
	items, err := q.PendingBytes(0, math.MaxInt64)
	if err != nil {
		t.Fatalf("PendingBytes: %v", err)
	}
	if len(items) != 2 || items[0].BatchID != "1" || items[1].BatchID != "2" {
		t.Fatalf("capacity failure changed pending batches: %+v", items)
	}
	if err := q.enqueue("2", []byte(`{"kind":"status","retry":true}`), Limits{MaxBatches: 2}); err != nil {
		t.Fatalf("idempotent overwrite at capacity failed: %v", err)
	}
	items, err = q.PendingBytes(0, math.MaxInt64)
	if err != nil || len(items) != 2 || string(items[1].Payload) != `{"kind":"status","retry":true}` {
		t.Fatalf("overwrite at capacity = %+v, %v", items, err)
	}
}

func TestQueueRefusesByteCapacityWithoutChangingStoredPayloads(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "bytes.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = q.Close() }()

	limits := Limits{MaxBatches: 10, MaxBytes: 10}
	if err := q.enqueue("one", []byte("12345"), limits); err != nil {
		t.Fatalf("enqueue first payload: %v", err)
	}
	if err := q.enqueue("two", []byte("67890"), limits); err != nil {
		t.Fatalf("enqueue exactly at byte limit: %v", err)
	}
	if err := q.enqueue("three", []byte("x"), limits); !errors.Is(err, ErrCapacity) {
		t.Fatalf("enqueue beyond byte capacity error = %v, want ErrCapacity", err)
	}
	stats, err := q.Stats()
	if err != nil || stats.TotalBatches() != 2 || stats.TotalBytes() != 10 {
		t.Fatalf("stats after capacity rejection = %+v, %v", stats, err)
	}
}

func TestDeadLetterPreservesPayloadAndCountsAgainstLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deadletters.db")
	q, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	limits := Limits{MaxBatches: 1, MaxBytes: 32}
	payload := []byte(`{"kind":"counters"}`)
	if err := q.enqueue("rejected", payload, limits); err != nil {
		t.Fatalf("enqueue rejected payload: %v", err)
	}
	if err := q.DeadLetter("rejected"); err != nil {
		t.Fatalf("DeadLetter: %v", err)
	}
	if pending, _ := q.PendingBytes(0, math.MaxInt64); len(pending) != 0 {
		t.Fatalf("pending after dead-letter move = %+v", pending)
	}
	deadLetters, err := q.deadLetters(0)
	if err != nil || len(deadLetters) != 1 || deadLetters[0].BatchID != "rejected" || string(deadLetters[0].Payload) != string(payload) {
		t.Fatalf("dead letters = %+v, %v", deadLetters, err)
	}
	stats, err := q.Stats()
	if err != nil || stats.DeadLetterBatches != 1 || stats.DeadLetterBytes != int64(len(payload)) || stats.TotalBatches() != 1 {
		t.Fatalf("dead-letter stats = %+v, %v", stats, err)
	}
	if err := q.enqueue("new", []byte(`{}`), limits); !errors.Is(err, ErrCapacity) {
		t.Fatalf("dead letter did not count against capacity: %v", err)
	}
	if err := q.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	q, err = Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = q.Close() }()
	deadLetters, err = q.deadLetters(0)
	if err != nil || len(deadLetters) != 1 || string(deadLetters[0].Payload) != string(payload) {
		t.Fatalf("dead letter after reopen = %+v, %v", deadLetters, err)
	}
}

func TestRequeueDeadLettersRestoresPayloadWithoutIncreasingStorage(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "requeue.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = q.Close() }()
	limits := Limits{MaxBatches: 2, MaxBytes: 16}
	for _, item := range []Item{{BatchID: "one", Payload: []byte("1111")}, {BatchID: "two", Payload: []byte("2222")}} {
		if err := q.enqueue(item.BatchID, item.Payload, limits); err != nil {
			t.Fatalf("enqueue %s: %v", item.BatchID, err)
		}
		if err := q.DeadLetter(item.BatchID); err != nil {
			t.Fatalf("dead-letter %s: %v", item.BatchID, err)
		}
	}
	before, err := q.Stats()
	if err != nil {
		t.Fatalf("stats before replay: %v", err)
	}
	restored, err := q.RequeueDeadLetters(1)
	if err != nil || restored != 1 {
		t.Fatalf("RequeueDeadLetters = %d, %v; want 1", restored, err)
	}
	after, err := q.Stats()
	if err != nil || after.PendingBatches != 1 || after.DeadLetterBatches != 1 || after.TotalBytes() != before.TotalBytes() {
		t.Fatalf("stats after bounded replay = %+v, %v; before %+v", after, err, before)
	}
	restored, err = q.RequeueDeadLetters(0)
	if err != nil || restored != 1 {
		t.Fatalf("restore remaining dead letters = %d, %v; want 1", restored, err)
	}
	if pending, err := q.PendingBytes(0, math.MaxInt64); err != nil || len(pending) != 2 {
		t.Fatalf("pending after replay = %+v, %v", pending, err)
	}
}
