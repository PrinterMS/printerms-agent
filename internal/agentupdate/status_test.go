package agentupdate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStatusStorePersistsAllowlistedPrivacySafeState(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "update-status.json")
	store := NewStatusStore(path, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(StateCandidateStaged, "1.4.0", 42, ""); err != nil {
		t.Fatal(err)
	}
	current := store.Current()
	if current == nil || current.State != StateCandidateStaged || current.TargetVersion != "1.4.0" ||
		current.ManifestSequence != 42 || current.UpdatedAt != "2026-07-15T12:00:00Z" {
		t.Fatalf("Current() = %+v", current)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"candidate_path", "https://", "error_message", "manifest_digest"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("status leaks %q: %s", forbidden, raw)
		}
	}
	reloaded := NewStatusStore(path, func() time.Time { return now })
	if err := reloaded.Load(); err != nil || reloaded.Current() == nil || reloaded.Current().State != StateCandidateStaged {
		t.Fatalf("reloaded status = %+v, %v", reloaded.Current(), err)
	}
}

func TestStatusStoreRejectsInvalidStateAndFailureCode(t *testing.T) {
	store := NewStatusStore(filepath.Join(t.TempDir(), "status.json"), nil)
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		state   string
		version string
		seq     uint64
		failure string
	}{
		{state: "arbitrary", version: "1.0.0", seq: 1},
		{state: StateFailed, version: "1.0.0", seq: 1},
		{state: StateFailed, version: "1.0.0", seq: 1, failure: "raw network timeout"},
		{state: StateCandidateStaged, version: "1.0.0", seq: 1, failure: FailureArtifactDownload},
		{state: StateCandidateStaged, version: "v1.0.0", seq: 1},
		{state: StateCandidateStaged, version: "1.0.0", seq: 0},
	} {
		if err := store.Set(test.state, test.version, test.seq, test.failure); err == nil {
			t.Fatalf("Set(%+v) unexpectedly succeeded", test)
		}
	}
	if err := store.Set(StateFailed, "1.0.0", 1, FailureArtifactDownload); err != nil {
		t.Fatalf("Set(valid failure) error = %v", err)
	}
}

func TestSoakWaitingIsNeverAPersistedState(t *testing.T) {
	if StateSoakWaiting != "soak_waiting" {
		t.Fatalf("StateSoakWaiting = %q", StateSoakWaiting)
	}
	if _, valid := validStates[StateSoakWaiting]; valid {
		t.Fatal("soak_waiting must not be in validStates: older validators would reject the file")
	}
	err := validateStatus(Status{
		SchemaVersion: statusSchemaVersion, State: StateSoakWaiting, TargetVersion: "2.0.0",
		ManifestSequence: 2, UpdatedAt: "2026-07-15T12:00:00Z",
	})
	if err == nil {
		t.Fatal("validateStatus accepted soak_waiting")
	}
	store := NewStatusStore(filepath.Join(t.TempDir(), "status.json"), nil)
	if loadErr := store.Load(); loadErr != nil {
		t.Fatal(loadErr)
	}
	if setErr := store.Set(StateSoakWaiting, "2.0.0", 2, ""); setErr == nil {
		t.Fatal("Set persisted soak_waiting")
	}
}

func TestStatusNotBeforeIsNeverSerialized(t *testing.T) {
	notBefore := time.Date(2026, 7, 16, 12, 0, 0, 0, time.UTC)
	raw, err := json.Marshal(Status{
		SchemaVersion: statusSchemaVersion, State: StateManifestVerified, TargetVersion: "2.0.0",
		ManifestSequence: 2, UpdatedAt: "2026-07-15T12:00:00Z", NotBefore: &notBefore,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "not_before") || strings.Contains(string(raw), "NotBefore") ||
		strings.Contains(string(raw), "2026-07-16") {
		t.Fatalf("Status leaks the soak deadline into JSON: %s", raw)
	}
}

func TestSetTransientOverlaysCurrentWithoutTouchingDisk(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "update-status.json")
	store := NewStatusStore(path, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(StateManifestVerified, "2.0.0", 2, ""); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	notBefore := now.Add(24 * time.Hour)
	if err := store.SetTransient(StateSoakWaiting, "2.0.0", 2, "", &notBefore); err != nil {
		t.Fatal(err)
	}
	current := store.Current()
	if current == nil || current.State != StateSoakWaiting || current.TargetVersion != "2.0.0" ||
		current.ManifestSequence != 2 || current.NotBefore == nil || !current.NotBefore.Equal(notBefore) {
		t.Fatalf("Current() = %+v, want the soak_waiting overlay with its deadline", current)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) {
		t.Fatalf("SetTransient touched the status file: %v\nbefore=%s\nafter=%s", err, before, after)
	}
	if strings.Contains(string(after), "soak_waiting") {
		t.Fatalf("overlay was persisted: %s", after)
	}

	reloaded := NewStatusStore(path, func() time.Time { return now })
	if err := reloaded.Load(); err != nil {
		t.Fatalf("status file written around a soak wait no longer loads: %v", err)
	}
	if got := reloaded.Current(); got == nil || got.State != StateManifestVerified || got.NotBefore != nil {
		t.Fatalf("reloaded Current() = %+v", got)
	}
}

func TestSetTransientWorksWithoutAPersistedStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "update-status.json")
	store := NewStatusStore(path, nil)
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	notBefore := time.Now().Add(time.Hour).UTC()
	if err := store.SetTransient(StateSoakWaiting, "2.0.0", 2, "", &notBefore); err != nil {
		t.Fatal(err)
	}
	if current := store.Current(); current == nil || current.State != StateSoakWaiting {
		t.Fatalf("Current() = %+v", current)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("SetTransient created a status file: %v", err)
	}
}

func TestSetDetailedClearsTheTransientOverlay(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	store := NewStatusStore(filepath.Join(t.TempDir(), "update-status.json"), func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(StateManifestVerified, "2.0.0", 2, ""); err != nil {
		t.Fatal(err)
	}
	notBefore := now.Add(24 * time.Hour)
	if err := store.SetTransient(StateSoakWaiting, "2.0.0", 2, "", &notBefore); err != nil {
		t.Fatal(err)
	}

	if err := store.Set(StateManifestVerified, "2.0.0", 2, ""); err != nil {
		t.Fatal(err)
	}
	if current := store.Current(); current == nil || current.State != StateManifestVerified || current.NotBefore != nil {
		t.Fatalf("overlay survived an identical Set: %+v", current)
	}

	if err := store.SetTransient(StateSoakWaiting, "2.0.0", 2, "", &notBefore); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(StateCandidateStaged, "2.0.0", 2, ""); err != nil {
		t.Fatal(err)
	}
	if current := store.Current(); current == nil || current.State != StateCandidateStaged || current.NotBefore != nil {
		t.Fatalf("overlay survived a real transition: %+v", current)
	}
}

func TestSetTransientRejectsAnythingButASoakWait(t *testing.T) {
	store := NewStatusStore(filepath.Join(t.TempDir(), "update-status.json"), nil)
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	notBefore := time.Date(2026, 7, 16, 12, 0, 0, 0, time.UTC)
	for name, call := range map[string]func() error{
		"persisted state":   func() error { return store.SetTransient(StateManifestVerified, "2.0.0", 2, "", nil) },
		"detail on soak":    func() error { return store.SetTransient(StateSoakWaiting, "2.0.0", 2, "dns", &notBefore) },
		"invalid version":   func() error { return store.SetTransient(StateSoakWaiting, "v2.0", 2, "", &notBefore) },
		"zero manifest seq": func() error { return store.SetTransient(StateSoakWaiting, "2.0.0", 0, "", &notBefore) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err == nil {
				t.Fatal("SetTransient accepted it")
			}
			if current := store.Current(); current != nil {
				t.Fatalf("a rejected overlay is visible: %+v", current)
			}
		})
	}
}

func TestSetTransientReplayKeepsItsTimestampAndCurrentIsACopy(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	store := NewStatusStore(filepath.Join(t.TempDir(), "update-status.json"), func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	notBefore := now.Add(24 * time.Hour)
	if err := store.SetTransient(StateSoakWaiting, "2.0.0", 2, "", &notBefore); err != nil {
		t.Fatal(err)
	}
	first := store.Current()
	now = now.Add(time.Hour)
	if err := store.SetTransient(StateSoakWaiting, "2.0.0", 2, "", &notBefore); err != nil {
		t.Fatal(err)
	}
	replayed := store.Current()
	if !replayed.Equal(*first) || replayed.UpdatedAt != "2026-07-15T12:00:00Z" {
		t.Fatalf("a replay of the same wait changed the overlay: %+v -> %+v", first, replayed)
	}
	*replayed.NotBefore = replayed.NotBefore.Add(-48 * time.Hour)
	if current := store.Current(); !current.NotBefore.Equal(notBefore) {
		t.Fatalf("Current() shares the deadline with callers: %s", current.NotBefore)
	}
	later := notBefore.Add(time.Hour)
	if err := store.SetTransient(StateSoakWaiting, "2.0.0", 2, "", &later); err != nil {
		t.Fatal(err)
	}
	if current := store.Current(); !current.NotBefore.Equal(later) || current.UpdatedAt != "2026-07-15T13:00:00Z" {
		t.Fatalf("a new deadline did not replace the overlay: %+v", current)
	}
}

func TestStatusEqualComparesTheDeadlineByValue(t *testing.T) {
	deadline := time.Date(2026, 7, 16, 12, 0, 0, 0, time.UTC)
	sameInstant := deadline.In(time.FixedZone("CEST", 2*60*60))
	base := Status{SchemaVersion: 1, State: StateSoakWaiting, TargetVersion: "2.0.0", ManifestSequence: 2, UpdatedAt: "2026-07-15T12:00:00Z"}
	withDeadline, sameDeadline, otherDeadline := base, base, base
	withDeadline.NotBefore, sameDeadline.NotBefore = &deadline, &sameInstant
	later := deadline.Add(time.Second)
	otherDeadline.NotBefore = &later
	if !withDeadline.Equal(sameDeadline) {
		t.Fatal("the same instant through different pointers is not equal")
	}
	if withDeadline.Equal(otherDeadline) || withDeadline.Equal(base) || base.Equal(withDeadline) {
		t.Fatal("different deadlines compare equal")
	}
	changed := base
	changed.TargetVersion = "2.0.1"
	if base.Equal(changed) || !base.Equal(base) {
		t.Fatal("Equal ignores the other fields")
	}
}
