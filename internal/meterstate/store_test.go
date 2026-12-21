package meterstate

import (
	"os"
	"path/filepath"
	"testing"
)

// ADR-0071
func TestStoreRoundTripsAndIgnoresUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "meter_memory.json")
	store := NewStore(path)
	want := map[string]Memory{"Ricoh\x00S1": {Rule: "builtin:ricoh", Split: true, Color: true, TotalSource: TotalStandard, ScanSource: "ricoh:874+873"}}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil || got["Ricoh\x00S1"] != want["Ricoh\x00S1"] {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	if err := os.WriteFile(path, []byte(`{"HP\u0000S2":{"rule":"r","split":true,"future":1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = store.Load()
	if err != nil || !got["HP\x00S2"].Split {
		t.Fatalf("unknown field: %+v, %v", got, err)
	}
}

func TestStoreDropsInvalidEntriesAndRejectsCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "meter_memory.json")
	if err := os.WriteFile(path, []byte(`{"a":{"rule":"r","total_source":"fax"},"b":{"rule":"r","split":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := NewStore(path).Load()
	if err == nil || len(got) != 1 || !got["b"].Split {
		t.Fatalf("invalid entry must be left out with a warning: %+v, %v", got, err)
	}
	if err := os.WriteFile(path, []byte(`{"a":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := NewStore(path).Load(); err == nil || len(got) != 0 {
		t.Fatalf("corrupt file: %+v, %v", got, err)
	}
	if got, err := NewStore(filepath.Join(t.TempDir(), "missing.json")).Load(); err != nil || len(got) != 0 {
		t.Fatalf("missing file: %+v, %v", got, err)
	}
	if err := NewStore(path).Save(map[string]Memory{"": {}}); err == nil {
		t.Fatal("all-invalid save must fail and keep the previous file")
	}
}
