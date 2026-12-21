package queue

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func asOldRelease(t *testing.T, path string, fn func(pending, deadLetters *bolt.Bucket) error) {
	t.Helper()
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	updateErr := db.Update(func(tx *bolt.Tx) error {
		return fn(tx.Bucket(outboxBucket), tx.Bucket(deadLetterBucket))
	})
	if err := errors.Join(updateErr, db.Close()); err != nil {
		t.Fatal(err)
	}
}

func openQueue(t *testing.T, path string) *Queue {
	t.Helper()
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Close() })
	return q
}

func closeQueue(t *testing.T, q *Queue) {
	t.Helper()
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRecountsAfterRollbackToOldRelease(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(pending, deadLetters *bolt.Bucket) error
		want   Stats
	}{
		{
			name: "old release added",
			mutate: func(pending, deadLetters *bolt.Bucket) error {
				return errors.Join(pending.Put([]byte("p3"), []byte("333")), deadLetters.Put([]byte("d2"), []byte("22")))
			},
			want: Stats{PendingBatches: 3, PendingBytes: 23, DeadLetterBatches: 2, DeadLetterBytes: 12},
		},
		{
			name: "old release deleted",
			mutate: func(pending, deadLetters *bolt.Bucket) error {
				return errors.Join(pending.Delete([]byte("p1")), deadLetters.Delete([]byte("d1")))
			},
			want: Stats{PendingBatches: 1, PendingBytes: 10},
		},
		{
			name: "old release added and deleted",
			mutate: func(pending, deadLetters *bolt.Bucket) error {
				return errors.Join(
					pending.Delete([]byte("p1")), pending.Put([]byte("p3"), []byte("333")),
					deadLetters.Delete([]byte("d1")), deadLetters.Put([]byte("d2"), []byte("22")),
				)
			},
			want: Stats{PendingBatches: 2, PendingBytes: 13, DeadLetterBatches: 1, DeadLetterBytes: 2},
		},
		{
			name: "old release resized in place",
			mutate: func(pending, deadLetters *bolt.Bucket) error {
				return errors.Join(pending.Put([]byte("p1"), []byte("1")), deadLetters.Put([]byte("d1"), []byte("1")))
			},
			want: Stats{PendingBatches: 2, PendingBytes: 11, DeadLetterBatches: 1, DeadLetterBytes: 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "outbox.db")
			payload := []byte("0123456789")
			q := openQueue(t, path)
			if err := q.EnqueueMany([]Item{{"p1", payload}, {"p2", payload}, {"d1", payload}}, Limits{}); err != nil {
				t.Fatal(err)
			}
			if err := q.DeadLetter("d1"); err != nil {
				t.Fatal(err)
			}
			closeQueue(t, q)
			asOldRelease(t, path, tc.mutate)

			q = openQueue(t, path)
			if got, err := q.Stats(); err != nil || got != tc.want {
				t.Errorf("Stats = %+v, %v; want %+v", got, err, tc.want)
			}
			if got := scannedStats(t, q); got != tc.want {
				t.Fatalf("scan = %+v, want %+v", got, tc.want)
			}

			limits := Limits{MaxBatches: tc.want.TotalBatches() + 1, MaxBytes: tc.want.TotalBytes() + 4}
			if err := q.enqueue("fits", []byte("four"), limits); err != nil {
				t.Errorf("enqueue within the real limits: %v", err)
			}
			if err := q.enqueue("extra-batch", []byte("x"), Limits{MaxBatches: limits.MaxBatches}); !errors.Is(err, ErrCapacity) {
				t.Errorf("enqueue over the real batch limit = %v, want ErrCapacity", err)
			}
			if err := q.enqueue("extra-byte", []byte("x"), Limits{MaxBytes: limits.MaxBytes}); !errors.Is(err, ErrCapacity) {
				t.Errorf("enqueue over the real byte limit = %v, want ErrCapacity", err)
			}

			if _, err := q.RequeueDeadLetters(0); err != nil {
				t.Fatal(err)
			}
			items, err := q.PendingBytes(0, math.MaxInt64)
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range items {
				if err := q.AckMany([]string{item.BatchID}); err != nil {
					t.Fatal(err)
				}
			}
			assertStatsExact(t, q, Stats{})
		})
	}
}

func TestOpenKeepsFileOfLargeDrainedOutbox(t *testing.T) {
	const drainedBytes = 17 << 20
	path := filepath.Join(t.TempDir(), "outbox.db")
	q := openQueue(t, path)
	if err := q.enqueue("drained", bytes.Repeat([]byte("p"), drainedBytes), Limits{}); err != nil {
		t.Fatal(err)
	}
	if err := q.AckMany([]string{"drained"}); err != nil {
		t.Fatal(err)
	}
	closeQueue(t, q)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Size() < drainedBytes {
		t.Fatalf("test file is only %d bytes", before.Size())
	}

	q = openQueue(t, path)
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("Open replaced the outbox file")
	}
	assertStatsExact(t, q, Stats{})
}

func TestOpenKeepsFilePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not report POSIX file modes")
	}
	path := filepath.Join(t.TempDir(), "outbox.db")
	for _, step := range []string{"create", "reopen"} {
		closeQueue(t, openQueue(t, path))
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("mode after %s = %o, want 600", step, mode)
		}
	}
}

func TestUnchangedOpenDoesNotCommit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		items []Item
	}{
		{name: "empty"},
		{name: "populated", items: []Item{{"a", []byte("abc")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "outbox.db")
			lastCommit := func(q *Queue) int {
				var id int
				if err := q.db.View(func(tx *bolt.Tx) error { id = tx.ID(); return nil }); err != nil {
					t.Fatal(err)
				}
				return id
			}
			q := openQueue(t, path)
			if len(tc.items) > 0 {
				if err := q.EnqueueMany(tc.items, Limits{}); err != nil {
					t.Fatal(err)
				}
			}
			want := lastCommit(q)
			closeQueue(t, q)
			if got := lastCommit(openQueue(t, path)); got != want {
				t.Fatalf("unchanged open committed: txid %d, want %d", got, want)
			}
		})
	}
}

func TestDecrementsSaturateAtZero(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   func(q *Queue) error
	}{
		{"overwrite with less", func(q *Queue) error { return q.enqueue("p", []byte("1"), Limits{}) }},
		{"ack", func(q *Queue) error { return q.AckMany([]string{"p"}) }},
		{"dead-letter", func(q *Queue) error { return q.DeadLetter("p") }},
		{"requeue", func(q *Queue) error { _, err := q.RequeueDeadLetters(0); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := openQueue(t, filepath.Join(t.TempDir(), "outbox.db"))
			if err := q.EnqueueMany([]Item{{"p", []byte("12345")}, {"d", []byte("12345")}}, Limits{}); err != nil {
				t.Fatal(err)
			}
			if err := q.DeadLetter("d"); err != nil {
				t.Fatal(err)
			}
			if err := q.db.Update(func(tx *bolt.Tx) error { return putStats(tx.Bucket(metaBucket), Stats{}) }); err != nil {
				t.Fatal(err)
			}
			if err := tc.op(q); err != nil {
				t.Fatal(err)
			}
			if err := q.db.View(func(tx *bolt.Tx) error {
				meta := tx.Bucket(metaBucket)
				for _, key := range [][]byte{metaKeyPendingBatches, metaKeyPendingBytes, metaKeyDeadLetterBatches, metaKeyDeadLetterBytes} {
					if value := getUint(meta, key); value > math.MaxInt64 {
						t.Errorf("%s wrapped to %d", key, value)
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
