package queue

import (
	"errors"

	bolt "go.etcd.io/bbolt"
)

var evidenceBucket = []byte("evidence")

// ADR-0649
func (q *Queue) EnqueueEvidence(items []Item, limits, shared Limits) error {
	if err := validateItems(items); err != nil {
		return err
	}
	if limits.MaxBatches < 0 || limits.MaxBytes < 0 || shared.MaxBatches < 0 || shared.MaxBytes < 0 {
		return errors.New("queue limits cannot be negative")
	}
	return q.db.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(evidenceBucket)
		if err != nil {
			return err
		}
		batches, bytes := bucketStats(bucket)
		for i := range items {
			existing := bucket.Get([]byte(items[i].BatchID))
			if existing == nil {
				batches++
			}
			bytes += int64(len(items[i].Payload) - len(existing))
		}
		general := readStats(tx.Bucket(metaBucket))
		if over(limits, batches, bytes) || over(shared, batches+general.TotalBatches(), bytes+general.TotalBytes()) {
			return ErrCapacity
		}
		for i := range items {
			if err := bucket.Put([]byte(items[i].BatchID), items[i].Payload); err != nil {
				return err
			}
		}
		return nil
	})
}

func over(limits Limits, batches int, bytes int64) bool {
	return (limits.MaxBatches > 0 && batches > limits.MaxBatches) || (limits.MaxBytes > 0 && bytes > limits.MaxBytes)
}

// ADR-0649
func (q *Queue) PendingEvidence(limit int, maxBytes int64) ([]Item, error) {
	var items []Item
	err := q.db.View(func(tx *bolt.Tx) error {
		if bucket := tx.Bucket(evidenceBucket); bucket != nil {
			items = firstItems(bucket, limit, maxBytes)
		}
		return nil
	})
	return items, err
}

// ADR-0649
func (q *Queue) AckEvidence(batchIDs []string) error {
	return q.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(evidenceBucket)
		if bucket == nil {
			return nil
		}
		for _, id := range batchIDs {
			if err := bucket.Delete([]byte(id)); err != nil {
				return err
			}
		}
		return nil
	})
}

// ADR-0649
func (q *Queue) PurgeEvidence() (int, error) {
	purged := 0
	err := q.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(evidenceBucket)
		if bucket == nil {
			return nil
		}
		purged, _ = bucketStats(bucket)
		return tx.DeleteBucket(evidenceBucket)
	})
	return purged, err
}

func (q *Queue) EvidenceStats() (int, int64, error) {
	var batches int
	var bytes int64
	err := q.db.View(func(tx *bolt.Tx) error {
		if bucket := tx.Bucket(evidenceBucket); bucket != nil {
			batches, bytes = bucketStats(bucket)
		}
		return nil
	})
	return batches, bytes, err
}
