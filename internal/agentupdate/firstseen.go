package agentupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	// ADR-0085
	FirstSeenFileName      = "agent-update-firstseen.json"
	firstSeenSchemaVersion = 1
	// ADR-0085
	SoakDuration = 24 * time.Hour

	maxFirstSeenEntries = 8
	maxFirstSeenBytes   = 4096
)

// ADR-0085
func NotBefore(issuedAt, firstSeen time.Time) time.Time {
	start := issuedAt
	if firstSeen.After(start) {
		start = firstSeen
	}
	return start.Add(SoakDuration)
}

type firstSeenEntry struct {
	Digest          string `json:"digest"`
	FirstVerifiedAt string `json:"first_verified_at"`
}

type firstSeenDocument struct {
	SchemaVersion int              `json:"schema_version"`
	Entries       []firstSeenEntry `json:"entries"`
}

type firstSeenRecord struct {
	digest string
	at     time.Time
}

// ADR-0085
type FirstSeenStore struct {
	path string
	now  func() time.Time
	log  *slog.Logger

	mu      sync.Mutex
	loaded  bool
	records []firstSeenRecord
}

func NewFirstSeenStore(path string, now func() time.Time) *FirstSeenStore {
	if now == nil {
		now = time.Now
	}
	return &FirstSeenStore{path: path, now: now}
}

func (store *FirstSeenStore) WithLogger(log *slog.Logger) *FirstSeenStore {
	store.log = log
	return store
}

// ADR-0085
func (store *FirstSeenStore) Record(digest string) (time.Time, error) {
	if !digestPattern.MatchString(digest) {
		return time.Time{}, errors.New("update first-seen digest is invalid")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.loadLocked()
	now := secondCeiling(store.now().UTC())
	for index, record := range store.records {
		if record.digest != digest {
			continue
		}
		if !record.at.After(now) {
			return record.at, nil
		}
		store.records[index].at = now
		return now, store.persistLocked()
	}
	if len(store.records) >= maxFirstSeenEntries {
		oldest := 0
		for index, record := range store.records {
			if record.at.Before(store.records[oldest].at) {
				oldest = index
			}
		}
		store.records = append(store.records[:oldest], store.records[oldest+1:]...)
	}
	store.records = append(store.records, firstSeenRecord{digest: digest, at: now})
	return now, store.persistLocked()
}

func (store *FirstSeenStore) loadLocked() {
	if store.loaded {
		return
	}
	store.loaded = true
	store.records = nil
	raw, err := atomicfile.ReadBounded(store.path, maxFirstSeenBytes)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		store.records, err = decodeFirstSeen(raw)
	}
	if err != nil {
		store.records = nil
		if store.log != nil {
			store.log.Warn("agent update first-seen record is unreadable; resetting it, pending update soaks restart now",
				slog.String("error", err.Error()))
		}
	}
}

func decodeFirstSeen(raw []byte) ([]firstSeenRecord, error) {
	var document firstSeenDocument
	if err := strictjson.Decode(raw, &document, maxFirstSeenBytes, 4); err != nil {
		return nil, fmt.Errorf("decode update first-seen record: %w", err)
	}
	if document.SchemaVersion != firstSeenSchemaVersion {
		return nil, fmt.Errorf("update first-seen schema_version = %d, want %d", document.SchemaVersion, firstSeenSchemaVersion)
	}
	if len(document.Entries) > maxFirstSeenEntries {
		return nil, fmt.Errorf("update first-seen record has more than %d entries", maxFirstSeenEntries)
	}
	records := make([]firstSeenRecord, 0, len(document.Entries))
	seen := make(map[string]struct{}, len(document.Entries))
	for _, entry := range document.Entries {
		if !digestPattern.MatchString(entry.Digest) {
			return nil, errors.New("update first-seen digest is invalid")
		}
		if _, duplicate := seen[entry.Digest]; duplicate {
			return nil, errors.New("update first-seen digest is duplicated")
		}
		seen[entry.Digest] = struct{}{}
		at, err := time.Parse(time.RFC3339, entry.FirstVerifiedAt)
		if err != nil || entry.FirstVerifiedAt != at.UTC().Format(time.RFC3339) {
			return nil, errors.New("update first-seen first_verified_at must be canonical UTC RFC3339")
		}
		records = append(records, firstSeenRecord{digest: entry.Digest, at: at.UTC()})
	}
	return records, nil
}

func (store *FirstSeenStore) persistLocked() error {
	document := firstSeenDocument{SchemaVersion: firstSeenSchemaVersion, Entries: make([]firstSeenEntry, 0, len(store.records))}
	for _, record := range store.records {
		document.Entries = append(document.Entries, firstSeenEntry{
			Digest: record.digest, FirstVerifiedAt: record.at.Format(time.RFC3339),
		})
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return err
	}
	if err := atomicfile.WritePrivate(store.path, raw); err != nil {
		return fmt.Errorf("persist update first-seen record: %w", err)
	}
	return nil
}

// ADR-0085
func secondCeiling(value time.Time) time.Time {
	truncated := value.Truncate(time.Second)
	if truncated.Before(value) {
		return truncated.Add(time.Second)
	}
	return truncated
}
