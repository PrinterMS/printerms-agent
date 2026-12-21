package agentupdate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStorePersistsHighWaterAndRejectsRollbackEquivocationAndJump(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	root, privateKeys := testRoot(t, 2, 2)
	path := filepath.Join(t.TempDir(), "update-manifest.json")
	store := NewStore(path, root, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	manifest := validManifest(now, 10, "1.0.0")
	envelope10 := signForTest(t, marshalManifest(t, manifest), privateKeys, "update-1", "update-2")
	installed, err := store.Install(envelope10)
	if err != nil || !installed {
		t.Fatalf("Install() = %v, %v", installed, err)
	}
	if installed, err := store.Install(envelope10); err != nil || installed {
		t.Fatalf("duplicate Install() = %v, %v", installed, err)
	}

	rollback := signForTest(t, marshalManifest(t, validManifest(now, 9, "0.9.0")), privateKeys, "update-1", "update-2")
	if _, err := store.Install(rollback); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback error = %v", err)
	}
	manifest.Artifacts[0].Size++
	equivocation := signForTest(t, marshalManifest(t, manifest), privateKeys, "update-1", "update-2")
	if _, err := store.Install(equivocation); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("equivocation error = %v", err)
	}
	jump := signForTest(t, marshalManifest(t, validManifest(now, 1011, "2.0.0")), privateKeys, "update-1", "update-2")
	if _, err := store.Install(jump); !errors.Is(err, ErrSequenceJump) {
		t.Fatalf("jump error = %v", err)
	}

	reloaded := NewStore(path, root, func() time.Time { return now })
	if err := reloaded.Load(); err != nil {
		t.Fatalf("Load(reloaded) error = %v", err)
	}
	if current := reloaded.Current(); current == nil || current.Manifest.Sequence != 10 {
		t.Fatalf("Current() = %+v", current)
	}
}

func TestStoreRetainsHighWaterWhenManifestIsMissing(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	root, privateKeys := testRoot(t, 2, 2)
	path := filepath.Join(t.TempDir(), "update-manifest.json")
	store := NewStore(path, root, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	envelope := signForTest(t, marshalManifest(t, validManifest(now, 3, "1.0.0")), privateKeys, "update-1", "update-2")
	if _, err := store.Install(envelope); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	reloaded := NewStore(path, root, func() time.Time { return now })
	if err := reloaded.Load(); err != nil {
		t.Fatal(err)
	}
	rollback := signForTest(t, marshalManifest(t, validManifest(now, 2, "0.9.0")), privateKeys, "update-1", "update-2")
	if _, err := reloaded.Install(rollback); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback after missing manifest error = %v", err)
	}
}

func TestStoreReturnsNoExpiredCurrentManifest(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	clock := now
	root, privateKeys := testRoot(t, 2, 2)
	store := NewStore(filepath.Join(t.TempDir(), "update-manifest.json"), root, func() time.Time { return clock })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	envelope := signForTest(t, marshalManifest(t, validManifest(now, 1, "1.0.0")), privateKeys, "update-1", "update-2")
	if _, err := store.Install(envelope); err != nil {
		t.Fatal(err)
	}
	clock = now.Add(25 * time.Hour)
	if current := store.Current(); current != nil {
		t.Fatalf("Current() = %+v after expiry", current)
	}
}

func TestInstallAssignedRejectsControlPlaneMismatchBeforeHighWaterAdvance(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	root, privateKeys := testRoot(t, 2, 2)
	path := filepath.Join(t.TempDir(), "update-manifest.json")
	store := NewStore(path, root, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	envelope := signForTest(t, marshalManifest(t, validManifest(now, 20, "2.0.0")), privateKeys, "update-1", "update-2")
	if _, err := store.InstallAssigned(envelope, "1.9.0", 20); err == nil {
		t.Fatal("InstallAssigned() accepted a target-version mismatch")
	}
	if _, err := store.InstallAssigned(envelope, "2.0.0", 19); err == nil {
		t.Fatal("InstallAssigned() accepted a sequence mismatch")
	}
	if _, err := os.Stat(path + ".state"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("high-water state exists after rejected assignment: %v", err)
	}
	if installed, err := store.InstallAssigned(envelope, "2.0.0", 20); err != nil || !installed {
		t.Fatalf("InstallAssigned(valid) = %v, %v", installed, err)
	}
}
