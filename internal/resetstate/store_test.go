package resetstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
)

func TestStoreRoundTripsSerialOnlyAndManufacturerScopedBaselinesPrivately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reset_baselines.json")
	store := NewStore(path)
	want := map[string]Baseline{
		"LEGACY-SERIAL":       {Total: 100},
		"Kyocera\x00SERIAL-2": {Total: 250, Unit: UnitImpressions, WrapBits: 32},
		"\x00UNKNOWN-VENDOR":  {Total: 300, Unit: UnitSheets},
	}
	if err := store.Save(want); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(got) != len(want) || got["LEGACY-SERIAL"].Total != 100 ||
		got["Kyocera\x00SERIAL-2"] != want["Kyocera\x00SERIAL-2"] ||
		got["\x00UNKNOWN-VENDOR"] != want["\x00UNKNOWN-VENDOR"] {
		t.Fatalf("Load() = %+v, want %+v", got, want)
	}
	if err := atomicfile.ValidatePrivate(path); err != nil {
		t.Fatalf("reset-baseline privacy: %v", err)
	}
}

func TestStoreReturnsEmptyStateWhenFileDoesNotExist(t *testing.T) {
	got, err := NewStore(filepath.Join(t.TempDir(), "missing.json")).Load()
	if err != nil || len(got) != 0 {
		t.Fatalf("missing Load() = %+v, %v", got, err)
	}
}

func TestStoreRejectsAmbiguousCorruptAndOversizedDocuments(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "duplicate identity", raw: `{"SERIAL":100,"SERIAL":200}`, want: "duplicate object key"},
		{name: "wrong value type", raw: `{"SERIAL":"100"}`, want: "cannot unmarshal"},
		{name: "trailing document", raw: `{"SERIAL":100}{}`, want: "trailing"},
		{name: "malformed", raw: `{"SERIAL":`, want: "decode"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "reset_baselines.json")
			if err := os.WriteFile(path, []byte(test.raw), 0o600); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
			if _, err := NewStore(path).Load(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Load() error = %v, want %q", err, test.want)
			}
		})
	}

	path := filepath.Join(t.TempDir(), "oversized.json")
	if err := os.WriteFile(path, make([]byte, maxStateBytes+1), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := NewStore(path).Load(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized Load() error = %v", err)
	}

	invalidUTF8Path := filepath.Join(t.TempDir(), "invalid-utf8.json")
	if err := os.WriteFile(invalidUTF8Path, []byte{'{', '"', 0xff, '"', ':', '1', '}'}, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := NewStore(invalidUTF8Path).Load(); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("invalid-UTF8 Load() error = %v", err)
	}
}

func TestStoreLoadsHealthyEntriesAndWarnsAboutInvalidEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reset_baselines.json")
	raw := `{"HEALTHY":100,"NEGATIVE":-1,"BAD\nKEY":200,"VENDOR\u0000":300}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	got, err := NewStore(path).Load()
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("Load() warning = %v", err)
	}
	if len(got) != 1 || got["HEALTHY"].Total != 100 {
		t.Fatalf("Load() healthy subset = %+v", got)
	}
}

func TestStorePartialSaveCommitsHealthyEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reset_baselines.json")
	store := NewStore(path)
	saveErr := store.Save(map[string]Baseline{"HEALTHY": {Total: 100}, "NEGATIVE": {Total: -1}})
	var warning *SaveWarning
	if !errors.As(saveErr, &warning) {
		t.Fatalf("Save() error = %v, want *SaveWarning", saveErr)
	}
	got, loadErr := store.Load()
	if loadErr != nil || len(got) != 1 || got["HEALTHY"].Total != 100 {
		t.Fatalf("Load() after partial save = %+v, %v", got, loadErr)
	}
}

func TestStorePreservesPreviousFileWhenEveryProposedEntryIsInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reset_baselines.json")
	store := NewStore(path)
	if err := store.Save(map[string]Baseline{"HEALTHY": {Total: 100}}); err != nil {
		t.Fatalf("initial Save() error = %v", err)
	}
	if err := store.Save(map[string]Baseline{"NEGATIVE": {Total: -1}}); err == nil {
		t.Fatal("invalid Save() unexpectedly succeeded")
	}
	got, err := store.Load()
	if err != nil || len(got) != 1 || got["HEALTHY"].Total != 100 {
		t.Fatalf("previous file was not preserved: %+v, %v", got, err)
	}
}

func TestStoreEnforcesEntryLimitOnLoadAndSave(t *testing.T) {
	tooMany := make(map[string]Baseline, maxBaselines+1)
	for index := 0; index <= maxBaselines; index++ {
		tooMany[baselineKey(index)] = Baseline{Total: int64(index)}
	}
	path := filepath.Join(t.TempDir(), "reset_baselines.json")
	store := NewStore(path)
	if err := store.Save(tooMany); err == nil || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("oversized Save() error = %v", err)
	}
	raw := makeBaselineJSON(t, tooMany)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := store.Load(); err == nil || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("too-many Load() error = %v", err)
	}
}

func TestStoreRejectsSerializedStateOverByteLimitWithoutReplacingPreviousFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reset_baselines.json")
	store := NewStore(path)
	if err := store.Save(map[string]Baseline{"HEALTHY": {Total: 100}}); err != nil {
		t.Fatalf("initial Save() error = %v", err)
	}
	large := make(map[string]Baseline, maxBaselines)
	padding := strings.Repeat("x", 260)
	for index := 0; index < maxBaselines; index++ {
		large[fmt.Sprintf("%05d-%s", index, padding)] = Baseline{Total: int64(index)}
	}
	if err := store.Save(large); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("byte-limit Save() error = %v", err)
	}
	got, err := store.Load()
	if err != nil || len(got) != 1 || got["HEALTHY"].Total != 100 {
		t.Fatalf("previous file after byte-limit rejection = %+v, %v", got, err)
	}
}

func TestStoreRejectsInvalidUTF8KeyBeforeJSONCanReplaceIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reset_baselines.json")
	store := NewStore(path)
	if err := store.Save(map[string]Baseline{"HEALTHY": {Total: 100}}); err != nil {
		t.Fatalf("initial Save() error = %v", err)
	}
	if err := store.Save(map[string]Baseline{string([]byte{0xff}): {Total: 200}}); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("invalid-UTF8 Save() error = %v", err)
	}
	got, err := store.Load()
	if err != nil || len(got) != 1 || got["HEALTHY"].Total != 100 {
		t.Fatalf("previous file after invalid-UTF8 rejection = %+v, %v", got, err)
	}
}

func baselineKey(index int) string {
	return fmt.Sprintf("SERIAL-%05d", index)
}

func makeBaselineJSON(t *testing.T, baselines map[string]Baseline) []byte {
	t.Helper()
	raw, err := json.Marshal(baselines)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	return raw
}
