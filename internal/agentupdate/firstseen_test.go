package agentupdate

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type firstSeenFile struct {
	SchemaVersion int `json:"schema_version"`
	Entries       []struct {
		Digest          string `json:"digest"`
		FirstVerifiedAt string `json:"first_verified_at"`
	} `json:"entries"`
}

func firstSeenDigest(index int) string {
	return strings.Repeat(fmt.Sprintf("%x", index%16), 63) + fmt.Sprintf("%x", (index/16)%16)
}

func readFirstSeenFile(t *testing.T, path string) firstSeenFile {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read first-seen file: %v", err)
	}
	var document firstSeenFile
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("first-seen file is not valid JSON: %v\n%s", err, raw)
	}
	return document
}

func TestNotBeforeIsLaterOfIssuedAtAndFirstSeenPlus24h(t *testing.T) {
	base := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	if SoakDuration != 24*time.Hour {
		t.Fatalf("SoakDuration = %s, want 24h", SoakDuration)
	}
	tests := []struct {
		name      string
		issuedAt  time.Time
		firstSeen time.Time
		want      time.Time
	}{
		{"first seen after issue", base.Add(-48 * time.Hour), base, base.Add(24 * time.Hour)},
		{"backdated issued_at cannot shorten the wait", base.Add(-30 * 24 * time.Hour), base, base.Add(24 * time.Hour)},
		{"issued_at ahead of first-seen wins", base.Add(10 * time.Minute), base, base.Add(24*time.Hour + 10*time.Minute)},
		{"equal", base, base, base.Add(24 * time.Hour)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := NotBefore(test.issuedAt, test.firstSeen); !got.Equal(test.want) {
				t.Fatalf("NotBefore() = %s, want %s", got, test.want)
			}
		})
	}
}

func TestVerifiedExposesIssuedAt(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	root, privateKeys := testRoot(t, 2, 2)
	manifest := validManifest(now, 4, "1.4.0")
	verified, err := Verify(signForTest(t, marshalManifest(t, manifest), privateKeys, "update-1", "update-2"), root, now)
	if err != nil {
		t.Fatal(err)
	}
	want := now.Add(-time.Hour)
	if !verified.IssuedAt.Equal(want) {
		t.Fatalf("Verified.IssuedAt = %s, want %s", verified.IssuedAt, want)
	}
}

func TestFirstSeenRecordsOnceAndKeepsTheFirstTime(t *testing.T) {
	now := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "agent-update-firstseen.json")
	store := NewFirstSeenStore(path, func() time.Time { return now })
	digest := firstSeenDigest(1)

	if _, found := store.FirstSeen(digest); found {
		t.Fatal("unknown digest reported as seen")
	}
	first, err := store.Record(digest)
	if err != nil || !first.Equal(now) {
		t.Fatalf("Record() = %s, %v; want %s", first, err, now)
	}
	now = now.Add(7 * time.Hour)
	again, err := store.Record(digest)
	if err != nil || !again.Equal(first) {
		t.Fatalf("second Record() = %s, %v; the first-seen time must not move from %s", again, err, first)
	}
	seen, found := store.FirstSeen(digest)
	if !found || !seen.Equal(first) {
		t.Fatalf("FirstSeen() = %s, %v", seen, found)
	}

	document := readFirstSeenFile(t, path)
	if document.SchemaVersion != 1 || len(document.Entries) != 1 || document.Entries[0].Digest != digest {
		t.Fatalf("persisted document = %+v", document)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("first-seen file mode = %v, %v; want 0600", info.Mode().Perm(), statErr)
		}
	}
}

func TestFirstSeenSurvivesARestart(t *testing.T) {
	now := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "agent-update-firstseen.json")
	digest := firstSeenDigest(2)
	first, err := NewFirstSeenStore(path, func() time.Time { return now }).Record(digest)
	if err != nil {
		t.Fatal(err)
	}

	later := now.Add(20 * time.Hour)
	reopened := NewFirstSeenStore(path, func() time.Time { return later })
	seen, found := reopened.FirstSeen(digest)
	if !found || !seen.Equal(first) {
		t.Fatalf("after restart FirstSeen() = %s, %v; want %s", seen, found, first)
	}
	again, err := reopened.Record(digest)
	if err != nil || !again.Equal(first) {
		t.Fatalf("after restart Record() = %s, %v; want %s", again, err, first)
	}
}

func TestFirstSeenEvictsTheOldestEntryAtEight(t *testing.T) {
	now := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "agent-update-firstseen.json")
	store := NewFirstSeenStore(path, func() time.Time { return now })
	for index := 0; index < 8; index++ {
		now = now.Add(time.Hour)
		if _, err := store.Record(firstSeenDigest(index)); err != nil {
			t.Fatal(err)
		}
	}
	if document := readFirstSeenFile(t, path); len(document.Entries) != 8 {
		t.Fatalf("entries = %d, want 8 before eviction", len(document.Entries))
	}

	now = now.Add(time.Hour)
	if _, err := store.Record(firstSeenDigest(8)); err != nil {
		t.Fatal(err)
	}
	document := readFirstSeenFile(t, path)
	if len(document.Entries) != 8 {
		t.Fatalf("entries = %d, want the cap of 8", len(document.Entries))
	}
	for _, entry := range document.Entries {
		if entry.Digest == firstSeenDigest(0) {
			t.Fatal("the oldest entry was not evicted")
		}
	}
	if _, found := store.FirstSeen(firstSeenDigest(0)); found {
		t.Fatal("evicted digest is still reported as seen")
	}
	for index := 1; index <= 8; index++ {
		if _, found := store.FirstSeen(firstSeenDigest(index)); !found {
			t.Fatalf("digest %d was lost; only the oldest may be evicted", index)
		}
	}
	reopened := NewFirstSeenStore(path, func() time.Time { return now })
	now = now.Add(time.Hour)
	if _, err := reopened.Record(firstSeenDigest(9)); err != nil {
		t.Fatal(err)
	}
	if document := readFirstSeenFile(t, path); len(document.Entries) != 8 {
		t.Fatalf("entries after reopen = %d, want 8", len(document.Entries))
	}
}

func TestFirstSeenResetsACorruptFileAndRestartsTheSoak(t *testing.T) {
	now := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	digest := firstSeenDigest(3)
	for name, content := range map[string]string{
		"not json":             "{{{",
		"truncated":            `{"schema_version":1,"entries":[{"digest":"`,
		"unknown field":        `{"schema_version":1,"entries":[],"extra":true}`,
		"wrong schema version": `{"schema_version":2,"entries":[]}`,
		"empty file":           "",
		"duplicate keys":       `{"schema_version":1,"schema_version":1,"entries":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent-update-firstseen.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			store := NewFirstSeenStore(path, func() time.Time { return now })
			if _, found := store.FirstSeen(digest); found {
				t.Fatal("a corrupt file produced a first-seen time")
			}
			recorded, err := store.Record(digest)
			if err != nil {
				t.Fatalf("Record() after corruption error = %v; the store must reset and continue", err)
			}
			if !recorded.Equal(now) {
				t.Fatalf("Record() = %s, want a fresh first-seen of %s (fail safe: the soak restarts from now)", recorded, now)
			}
			document := readFirstSeenFile(t, path)
			if document.SchemaVersion != 1 || len(document.Entries) != 1 || document.Entries[0].Digest != digest {
				t.Fatalf("reset document = %+v", document)
			}
		})
	}
}

func TestFirstSeenMissingFileIsNotAnError(t *testing.T) {
	now := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "agent-update-firstseen.json")
	store := NewFirstSeenStore(path, func() time.Time { return now })
	if _, found := store.FirstSeen(firstSeenDigest(4)); found {
		t.Fatal("missing file produced a first-seen time")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("FirstSeen() must not create the file: %v", err)
	}
}

func TestFirstSeenPullsAFutureRecordBackToNow(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), FirstSeenFileName)
	store := NewFirstSeenStore(path, func() time.Time { return now })
	digest := firstSeenDigest(5)
	if _, err := store.Record(digest); err != nil {
		t.Fatal(err)
	}
	corrected := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	reopened := NewFirstSeenStore(path, func() time.Time { return corrected })
	got, err := reopened.Record(digest)
	if err != nil || !got.Equal(corrected) {
		t.Fatalf("Record() after a clock correction = %s, %v; want %s", got, err, corrected)
	}
	if persisted := readFirstSeenFile(t, path); persisted.Entries[0].FirstVerifiedAt != "2026-10-21T08:00:00Z" {
		t.Fatalf("corrected first-seen not persisted: %+v", persisted)
	}
}

func TestFirstSeenRoundsUpToTheStoredSecond(t *testing.T) {
	now := time.Date(2026, 10, 21, 8, 0, 0, 250_000_000, time.UTC)
	path := filepath.Join(t.TempDir(), FirstSeenFileName)
	got, err := NewFirstSeenStore(path, func() time.Time { return now }).Record(firstSeenDigest(6))
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 10, 21, 8, 0, 1, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("Record() = %s, want %s (never earlier than the real first sight)", got, want)
	}
	reloaded, found := NewFirstSeenStore(path, nil).FirstSeen(firstSeenDigest(6))
	if !found || !reloaded.Equal(got) {
		t.Fatalf("reloaded FirstSeen() = %s, %v; want %s", reloaded, found, got)
	}
}

func TestFirstSeenRejectsAnInvalidDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), FirstSeenFileName)
	if _, err := NewFirstSeenStore(path, nil).Record("not-a-digest"); err == nil {
		t.Fatal("Record() accepted an invalid digest")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("an invalid digest created the file: %v", err)
	}
}

func TestFirstSeenRejectsInvalidEntriesOnLoad(t *testing.T) {
	valid := firstSeenDigest(7)
	var tooMany []string
	for index := 0; index <= maxFirstSeenEntries; index++ {
		tooMany = append(tooMany, fmt.Sprintf(`{"digest":%q,"first_verified_at":"2026-10-21T08:00:00Z"}`, firstSeenDigest(index)))
	}
	for name, content := range map[string]string{
		"bad digest":         `{"schema_version":1,"entries":[{"digest":"xyz","first_verified_at":"2026-10-21T08:00:00Z"}]}`,
		"duplicate digest":   fmt.Sprintf(`{"schema_version":1,"entries":[{"digest":%q,"first_verified_at":"2026-10-21T08:00:00Z"},{"digest":%q,"first_verified_at":"2026-10-21T09:00:00Z"}]}`, valid, valid),
		"non-canonical time": fmt.Sprintf(`{"schema_version":1,"entries":[{"digest":%q,"first_verified_at":"2026-10-21T10:00:00+02:00"}]}`, valid),
		"too many entries":   `{"schema_version":1,"entries":[` + strings.Join(tooMany, ",") + `]}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), FirstSeenFileName)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, found := NewFirstSeenStore(path, nil).FirstSeen(valid); found {
				t.Fatal("an invalid file produced a first-seen time")
			}
		})
	}
}

func TestFirstSeenKeepsTheTimeInMemoryWhenTheFileCannotBeWritten(t *testing.T) {
	now := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), FirstSeenFileName)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	store := NewFirstSeenStore(path, func() time.Time { return now }).
		WithLogger(slog.New(slog.NewTextHandler(&logged, nil)))
	digest := firstSeenDigest(8)
	first, err := store.Record(digest)
	if err == nil || !first.Equal(now) {
		t.Fatalf("Record() = %s, %v; want the in-memory time and the write error", first, err)
	}
	if !strings.Contains(logged.String(), "first-seen record is unreadable") {
		t.Fatalf("the unreadable file was not logged: %q", logged.String())
	}
	now = now.Add(time.Hour)
	again, _ := store.Record(digest)
	if !again.Equal(first) {
		t.Fatalf("second Record() = %s; the in-memory first-seen must not move from %s", again, first)
	}
}

func (store *FirstSeenStore) FirstSeen(digest string) (time.Time, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.loadLocked()
	for _, record := range store.records {
		if record.digest == digest {
			return record.at, true
		}
	}
	return time.Time{}, false
}
