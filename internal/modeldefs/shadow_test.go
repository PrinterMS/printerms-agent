package modeldefs_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

func TestShadowAndActiveStoresOnlyActivateTheirOwnPurpose(t *testing.T) {
	root, keys := testTrustRoot(t, 2, 2)
	now := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	directory := t.TempDir()
	active := modeldefs.NewStore(filepath.Join(directory, "model-definitions.json"), root, clock)
	shadow := modeldefs.NewShadowStore(filepath.Join(directory, "model-definitions-shadow.json"), root, clock)
	for _, store := range []*modeldefs.Store{active, shadow} {
		if err := store.Load(); err != nil {
			t.Fatalf("Load() error = %v", err)
		}
	}
	shadowBundle := testBundle(now, 3)
	shadowBundle.Purpose = modeldefs.PurposeShadow
	shadowEnvelope := signBundle(t, shadowBundle, keys, "key-1", "key-2")
	activeEnvelope := signBundle(t, testBundle(now, 2), keys, "key-1", "key-2")

	if changed, err := active.Install(shadowEnvelope); changed || !errors.Is(err, modeldefs.ErrWrongPurpose) {
		t.Fatalf("active.Install(shadow) = %t, %v", changed, err)
	}
	if changed, err := shadow.Install(activeEnvelope); changed || !errors.Is(err, modeldefs.ErrWrongPurpose) {
		t.Fatalf("shadow.Install(active) = %t, %v", changed, err)
	}
	if changed, err := shadow.Install(shadowEnvelope); err != nil || !changed {
		t.Fatalf("shadow.Install(shadow) = %t, %v", changed, err)
	}
	selection, matched, err := shadow.Resolve(modeldefs.Identity{
		Manufacturer: "Kyocera", Model: "TASKalfa 3253ci", SysObjectID: "1.3.6.1.4.1.1347.41",
	})
	if err != nil || !matched || selection.DefinitionID != "kyocera-family" || selection.BundleVersion != "test-v1" {
		t.Fatalf("shadow.Resolve() = %+v, %t, %v", selection, matched, err)
	}

	reloaded := modeldefs.NewShadowStore(filepath.Join(directory, "model-definitions-shadow.json"), root, clock)
	if err := reloaded.Load(); err != nil || reloaded.Digest() == "" {
		t.Fatalf("reloaded shadow store = %q, %v", reloaded.Digest(), err)
	}
	misplaced := modeldefs.NewStore(filepath.Join(directory, "model-definitions-shadow.json"), root, clock)
	if err := misplaced.Load(); !errors.Is(err, modeldefs.ErrWrongPurpose) || misplaced.Digest() != "" {
		t.Fatalf("active store loading a shadow file = %q, %v", misplaced.Digest(), err)
	}
}

func TestVerifyRejectsAnUnknownBundlePurpose(t *testing.T) {
	root, keys := testTrustRoot(t, 2, 2)
	now := time.Now().UTC()
	bundle := testBundle(now, 1)
	bundle.Purpose = "billing"
	if _, err := modeldefs.Verify(signBundle(t, bundle, keys, "key-1", "key-2"), root, now); err == nil {
		t.Fatal("an unknown bundle purpose was accepted")
	}
}
