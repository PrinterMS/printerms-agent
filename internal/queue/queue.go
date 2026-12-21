package queue

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	outboxBucket     = []byte("outbox")
	deadLetterBucket = []byte("deadletter")
	metaBucket       = []byte("meta")

	metaKeyPendingBatches    = []byte("pending_batches")
	metaKeyPendingBytes      = []byte("pending_bytes")
	metaKeyDeadLetterBatches = []byte("deadletter_batches")
	metaKeyDeadLetterBytes   = []byte("deadletter_bytes")
)

// ADR-0068
var ErrCapacity = errors.New("outbox capacity reached")

// ADR-0068
var ErrDeadLettered = errors.New("batch is in the dead-letter store")

// ADR-0068
type Queue struct {
	db *bolt.DB
}

type Item struct {
	BatchID string
	Payload []byte
}

// ADR-0068
type Limits struct {
	MaxBatches int
	MaxBytes   int64
}

// ADR-0068
type Stats struct {
	PendingBatches int
	// ADR-0068
	PendingBytes      int64
	DeadLetterBatches int
	DeadLetterBytes   int64
}

func (s Stats) TotalBatches() int { return s.PendingBatches + s.DeadLetterBatches }
func (s Stats) TotalBytes() int64 { return s.PendingBytes + s.DeadLetterBytes }

// ADR-0068
func Open(path string) (*Queue, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create outbox dir %s: %w", dir, err)
		}
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open outbox %s: %w", path, err)
	}
	q := &Queue{db: db}
	if err := q.rebuildMeta(); err != nil {
		_ = q.db.Close()
		return nil, fmt.Errorf("init outbox buckets: %w", err)
	}
	return q, nil
}

// ADR-0068
func (q *Queue) rebuildMeta() error {
	tx, err := q.db.Begin(true)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	initialized := tx.Bucket(outboxBucket) != nil && tx.Bucket(deadLetterBucket) != nil && tx.Bucket(metaBucket) != nil
	pending, err := tx.CreateBucketIfNotExists(outboxBucket)
	if err != nil {
		return err
	}
	deadLetters, err := tx.CreateBucketIfNotExists(deadLetterBucket)
	if err != nil {
		return err
	}
	meta, err := tx.CreateBucketIfNotExists(metaBucket)
	if err != nil {
		return err
	}
	actual := collectStats(pending, deadLetters)
	if initialized && readStats(meta) == actual {
		return nil
	}
	if err := putStats(meta, actual); err != nil {
		return err
	}
	return tx.Commit()
}

func getUint(meta *bolt.Bucket, key []byte) uint64 {
	value := meta.Get(key)
	if len(value) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(value)
}

func putUint(meta *bolt.Bucket, key []byte, value uint64) error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], value)
	return meta.Put(key, buf[:])
}

func readStats(meta *bolt.Bucket) Stats {
	pendingBatches := getUint(meta, metaKeyPendingBatches)
	pendingBytes := getUint(meta, metaKeyPendingBytes)
	deadLetterBatches := getUint(meta, metaKeyDeadLetterBatches)
	deadLetterBytes := getUint(meta, metaKeyDeadLetterBytes)
	return Stats{
		PendingBatches: int(pendingBatches), PendingBytes: int64(pendingBytes), //nolint:gosec // counts are never negative
		DeadLetterBatches: int(deadLetterBatches), DeadLetterBytes: int64(deadLetterBytes), //nolint:gosec // counts are never negative
	}
}

// ADR-0068
func putStats(meta *bolt.Bucket, stats Stats) error {
	return errors.Join(
		putUint(meta, metaKeyPendingBatches, uint64(max(0, stats.PendingBatches))),       //nolint:gosec // clamped to zero
		putUint(meta, metaKeyPendingBytes, uint64(max(0, stats.PendingBytes))),           //nolint:gosec // clamped to zero
		putUint(meta, metaKeyDeadLetterBatches, uint64(max(0, stats.DeadLetterBatches))), //nolint:gosec // clamped to zero
		putUint(meta, metaKeyDeadLetterBytes, uint64(max(0, stats.DeadLetterBytes))),     //nolint:gosec // clamped to zero
	)
}

// ADR-0068
func updateStats(tx *bolt.Tx, fn func(*Stats)) error {
	meta := tx.Bucket(metaBucket)
	stats := readStats(meta)
	fn(&stats)
	return putStats(meta, stats)
}

// ADR-0068
func (q *Queue) EnqueueMany(items []Item, limits Limits) error {
	if err := validateItems(items); err != nil {
		return err
	}
	if limits.MaxBatches < 0 || limits.MaxBytes < 0 {
		return errors.New("queue limits cannot be negative")
	}
	return q.db.Update(func(tx *bolt.Tx) error {
		pending := tx.Bucket(outboxBucket)
		deadLetters := tx.Bucket(deadLetterBucket)
		currentStats := readStats(tx.Bucket(metaBucket))
		newBatches := 0
		additionalBytes := int64(0)
		for i := range items {
			key := []byte(items[i].BatchID)
			if deadLetters.Get(key) != nil {
				return fmt.Errorf("%w: %s", ErrDeadLettered, items[i].BatchID)
			}
			existing := pending.Get(key)
			if existing == nil {
				newBatches++
			}
			additionalBytes += int64(len(items[i].Payload) - len(existing))
		}
		projectedBatches := currentStats.TotalBatches() + newBatches
		projectedBytes := currentStats.TotalBytes() + additionalBytes
		if limits.MaxBatches > 0 && newBatches > 0 && projectedBatches > limits.MaxBatches {
			return ErrCapacity
		}
		if limits.MaxBytes > 0 && additionalBytes > 0 && projectedBytes > limits.MaxBytes {
			return ErrCapacity
		}
		for i := range items {
			if err := pending.Put([]byte(items[i].BatchID), items[i].Payload); err != nil {
				return err
			}
		}
		return updateStats(tx, func(stats *Stats) {
			stats.PendingBatches += newBatches
			stats.PendingBytes += additionalBytes
		})
	})
}

func validateItems(items []Item) error {
	if len(items) == 0 {
		return errors.New("at least one queue item is required")
	}
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		if items[i].BatchID == "" {
			return errors.New("batchID is required")
		}
		if len(items[i].Payload) == 0 {
			return fmt.Errorf("payload for batch %q is empty", items[i].BatchID)
		}
		if _, duplicate := seen[items[i].BatchID]; duplicate {
			return fmt.Errorf("duplicate batchID %q", items[i].BatchID)
		}
		seen[items[i].BatchID] = struct{}{}
	}
	return nil
}

func (q *Queue) PendingBytes(limit int, maxBytes int64) ([]Item, error) {
	var items []Item
	err := q.db.View(func(tx *bolt.Tx) error {
		items = firstItems(tx.Bucket(outboxBucket), limit, maxBytes)
		return nil
	})
	return items, err
}

func firstItems(bucket *bolt.Bucket, limit int, maxBytes int64) []Item {
	var items []Item
	total := int64(0)
	cursor := bucket.Cursor()
	for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
		if limit > 0 && len(items) >= limit {
			break
		}
		if len(items) > 0 && total+int64(len(value)) > maxBytes {
			break
		}
		total += int64(len(value))
		items = append(items, Item{BatchID: string(key), Payload: append([]byte(nil), value...)})
	}
	return items
}

// ADR-0068
func (q *Queue) AckMany(batchIDs []string) error {
	return q.db.Update(func(tx *bolt.Tx) error {
		pending := tx.Bucket(outboxBucket)
		removedBatches, removedBytes := 0, int64(0)
		for _, id := range batchIDs {
			key := []byte(id)
			value := pending.Get(key)
			if value == nil {
				continue
			}
			removedBatches++
			removedBytes += int64(len(value))
			if err := pending.Delete(key); err != nil {
				return err
			}
		}
		if removedBatches == 0 {
			return nil
		}
		return updateStats(tx, func(stats *Stats) {
			stats.PendingBatches -= removedBatches
			stats.PendingBytes -= removedBytes
		})
	})
}

// ADR-0068
func (q *Queue) DeadLetter(batchID string) error {
	if batchID == "" {
		return errors.New("batchID is required")
	}
	return q.db.Update(func(tx *bolt.Tx) error {
		pending := tx.Bucket(outboxBucket)
		deadLetters := tx.Bucket(deadLetterBucket)
		key := []byte(batchID)
		payload := pending.Get(key)
		if payload == nil {
			return nil
		}
		size := int64(len(payload))
		replaced := deadLetters.Get(key)
		replacedBytes := int64(len(replaced))
		if err := deadLetters.Put(key, payload); err != nil {
			return err
		}
		if err := pending.Delete(key); err != nil {
			return err
		}
		return updateStats(tx, func(stats *Stats) {
			stats.PendingBatches--
			stats.PendingBytes -= size
			if replaced == nil {
				stats.DeadLetterBatches++
			}
			stats.DeadLetterBytes += size - replacedBytes
		})
	})
}

// ADR-0068
func (q *Queue) RequeueDeadLetters(limit int) (int, error) {
	if limit < 0 {
		return 0, errors.New("limit cannot be negative")
	}
	restored := 0
	err := q.db.Update(func(tx *bolt.Tx) error {
		pending := tx.Bucket(outboxBucket)
		deadLetters := tx.Bucket(deadLetterBucket)
		cursor := deadLetters.Cursor()
		var keys [][]byte
		for key, _ := cursor.First(); key != nil; key, _ = cursor.Next() {
			if limit > 0 && len(keys) >= limit {
				break
			}
			keys = append(keys, append([]byte(nil), key...))
		}
		movedBytes, replacedBatches, replacedBytes := int64(0), 0, int64(0)
		for _, key := range keys {
			payload := deadLetters.Get(key)
			if payload == nil {
				continue
			}
			if existing := pending.Get(key); existing != nil {
				replacedBatches++
				replacedBytes += int64(len(existing))
			}
			movedBytes += int64(len(payload))
			if err := pending.Put(key, payload); err != nil {
				return err
			}
			if err := deadLetters.Delete(key); err != nil {
				return err
			}
			restored++
		}
		if restored == 0 {
			return nil
		}
		return updateStats(tx, func(stats *Stats) {
			stats.PendingBatches += restored - replacedBatches
			stats.PendingBytes += movedBytes - replacedBytes
			stats.DeadLetterBatches -= restored
			stats.DeadLetterBytes -= movedBytes
		})
	})
	return restored, err
}

func (q *Queue) Stats() (Stats, error) {
	var stats Stats
	err := q.db.View(func(tx *bolt.Tx) error {
		stats = readStats(tx.Bucket(metaBucket))
		return nil
	})
	return stats, err
}

func collectStats(pending, deadLetters *bolt.Bucket) Stats {
	pendingBatches, pendingBytes := bucketStats(pending)
	deadLetterBatches, deadLetterBytes := bucketStats(deadLetters)
	return Stats{
		PendingBatches: pendingBatches, PendingBytes: pendingBytes,
		DeadLetterBatches: deadLetterBatches, DeadLetterBytes: deadLetterBytes,
	}
}

func bucketStats(bucket *bolt.Bucket) (int, int64) {
	var batches int
	var bytes int64
	cursor := bucket.Cursor()
	for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
		batches++
		bytes += int64(len(value))
	}
	return batches, bytes
}

func (q *Queue) Close() error { return q.db.Close() }
