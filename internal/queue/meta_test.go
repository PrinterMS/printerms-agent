package queue

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func (q *Queue) enqueue(batchID string, payload []byte, limits Limits) error {
	return q.EnqueueMany([]Item{{BatchID: batchID, Payload: payload}}, limits)
}

func (q *Queue) deadLetters(limit int) ([]Item, error) {
	var items []Item
	err := q.db.View(func(tx *bolt.Tx) error {
		cursor := tx.Bucket(deadLetterBucket).Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			if limit > 0 && len(items) >= limit {
				break
			}
			items = append(items, Item{BatchID: string(key), Payload: append([]byte(nil), value...)})
		}
		return nil
	})
	return items, err
}

func (q *Queue) pendingLen() (int, error) {
	stats, err := q.Stats()
	return stats.PendingBatches, err
}

func scannedStats(t *testing.T, q *Queue) Stats {
	t.Helper()
	var stats Stats
	if err := q.db.View(func(tx *bolt.Tx) error {
		stats = collectStats(tx.Bucket(outboxBucket), tx.Bucket(deadLetterBucket))
		return nil
	}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	return stats
}

func assertStatsExact(t *testing.T, q *Queue, want Stats) {
	t.Helper()
	got, err := q.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if got != want {
		t.Fatalf("Stats = %+v, want %+v", got, want)
	}
	if scanned := scannedStats(t, q); scanned != want {
		t.Fatalf("scanned stats = %+v, want %+v", scanned, want)
	}
}

func TestStatsExactAfterMixedOperationsReopenAndMetaLoss(t *testing.T) {
	path := filepath.Join(t.TempDir(), "meta.db")
	q, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(q.EnqueueMany([]Item{{"a", []byte("111")}, {"b", []byte("22")}, {"c", []byte("4444")}}, Limits{}))
	must(q.enqueue("a", []byte("1"), Limits{}))
	must(q.DeadLetter("b"))
	must(q.AckMany([]string{"c", "missing", "c"}))
	must(q.enqueue("d", []byte("55555"), Limits{}))
	if _, err := q.RequeueDeadLetters(0); err != nil {
		t.Fatal(err)
	}
	must(q.DeadLetter("d"))
	want := Stats{PendingBatches: 2, PendingBytes: 3, DeadLetterBatches: 1, DeadLetterBytes: 5}
	assertStatsExact(t, q, want)
	must(q.Close())

	q, err = Open(path)
	must(err)
	assertStatsExact(t, q, want)
	must(q.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(metaBucket) }))
	must(q.Close())

	q, err = Open(path)
	must(err)
	defer func() { _ = q.Close() }()
	assertStatsExact(t, q, want)
}

func TestOpenRepairsWrappedMeta(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schema.db")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.enqueue("a", []byte("abc"), Limits{}); err != nil {
		t.Fatal(err)
	}
	if err := q.db.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		return errors.Join(putUint(meta, metaKeyPendingBatches, 99), putUint(meta, metaKeyPendingBytes, math.MaxUint64))
	}); err != nil {
		t.Fatal(err)
	}
	_ = q.Close()
	q, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	assertStatsExact(t, q, Stats{PendingBatches: 1, PendingBytes: 3})
}

func TestMetaStatsMatchScanAfterRandomOperations(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "random.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	rng := rand.New(rand.NewSource(42))
	id := func() string { return fmt.Sprintf("id-%02d", rng.Intn(30)) }
	limits := Limits{MaxBatches: 25, MaxBytes: 400}
	for step := 0; step < 400; step++ {
		switch rng.Intn(6) {
		case 0, 1:
			n := 1 + rng.Intn(3)
			seen := map[string]bool{}
			var items []Item
			for len(items) < n {
				k := id()
				if seen[k] {
					continue
				}
				seen[k] = true
				items = append(items, Item{BatchID: k, Payload: bytes.Repeat([]byte("x"), 1+rng.Intn(40))})
			}
			_ = q.EnqueueMany(items, limits)
		case 2:
			_ = q.AckMany([]string{id()})
		case 3:
			_ = q.AckMany([]string{id(), id(), id()})
		case 4:
			_ = q.DeadLetter(id())
		case 5:
			_, _ = q.RequeueDeadLetters(rng.Intn(3))
		}
		got, err := q.Stats()
		if err != nil {
			t.Fatal(err)
		}
		if want := scannedStats(t, q); got != want {
			t.Fatalf("step %d: meta %+v != scan %+v", step, got, want)
		}
	}
}

func TestAckManyDeletesInOneCall(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "ackmany.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	if err := q.EnqueueMany([]Item{{"a", []byte("1")}, {"b", []byte("2")}, {"c", []byte("3")}}, Limits{}); err != nil {
		t.Fatal(err)
	}
	if err := q.AckMany([]string{"a", "c", "nope"}); err != nil {
		t.Fatal(err)
	}
	if err := q.AckMany(nil); err != nil {
		t.Fatal(err)
	}
	items, err := q.PendingBytes(0, math.MaxInt64)
	if err != nil || len(items) != 1 || items[0].BatchID != "b" {
		t.Fatalf("pending = %+v, %v", items, err)
	}
	assertStatsExact(t, q, Stats{PendingBatches: 1, PendingBytes: 1})
}

func TestPendingBytesStopsAtTheBudgetButAlwaysReturnsTheFirstItem(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "bytes.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	if _, err := q.PendingBytes(10, 100); err != nil {
		t.Fatal(err)
	}
	if err := q.EnqueueMany([]Item{
		{"1", bytes.Repeat([]byte("a"), 50)},
		{"2", bytes.Repeat([]byte("b"), 30)},
		{"3", bytes.Repeat([]byte("c"), 30)},
		{"4", bytes.Repeat([]byte("d"), 5)},
	}, Limits{}); err != nil {
		t.Fatal(err)
	}
	ids := func(items []Item) string {
		s := ""
		for _, item := range items {
			s += item.BatchID
		}
		return s
	}
	for _, tc := range []struct {
		limit    int
		maxBytes int64
		want     string
	}{
		{0, 80, "12"},
		{0, 79, "1"},
		{0, 10, "1"},
		{1, 1000, "1"},
		{0, 1000, "1234"},
		{3, 1000, "123"},
	} {
		got, err := q.PendingBytes(tc.limit, tc.maxBytes)
		if err != nil || ids(got) != tc.want {
			t.Fatalf("PendingBytes(%d, %d) = %q, %v; want %q", tc.limit, tc.maxBytes, ids(got), err, tc.want)
		}
	}
}
