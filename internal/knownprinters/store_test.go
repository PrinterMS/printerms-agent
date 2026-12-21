package knownprinters

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestStoreSaveReplacesThePrivateFileAndLoadReturnsTheLatestHint(t *testing.T) {
	now := time.Date(2026, 7, 15, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "known_devices.json")
	store := storeWithClock(path, now)
	first := validHint(now)
	if err := store.Save([]Hint{first}); err != nil {
		t.Fatalf("first Save() error = %v", err)
	}
	second := first
	second.LastCounterAt = now.Add(-time.Hour)
	second.CounterPending = false
	if err := store.Save([]Hint{second}); err != nil {
		t.Fatalf("replacement Save() error = %v", err)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(got) != 1 || got[0].LastCounterAt != second.LastCounterAt || got[0].CounterPending {
		t.Fatalf("Load() = %+v", got)
	}
	if err := atomicfile.ValidatePrivate(path); err != nil {
		t.Fatalf("known-printer state privacy: %v", err)
	}
}

func TestStoreRoundTripsAnIPPUSBRoute(t *testing.T) {
	now := time.Date(2026, 7, 15, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "known_devices.json")
	store := storeWithClock(path, now)
	hint := Hint{
		Serial: "USB-SERIAL-1", Manufacturer: "Example", Host: "127.0.0.1",
		CommunityIndex: -1, IdentitySource: "ipp", LastSeenAt: now.Add(-time.Minute),
		IPPTarget: Target{
			Host: "127.0.0.1", Port: 60042, ResourcePath: "/ipp/print",
			Transport: printeripp.TransportIPPUSB, ConnectorSerial: "USB-SERIAL-1",
			ConnectorHWID: "1234&abcd",
		},
	}
	if err := store.Save([]Hint{hint}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	got, err := store.Load()
	if err != nil || len(got) != 1 || got[0].IPPTarget != hint.IPPTarget {
		t.Fatalf("Load() = %+v, %v", got, err)
	}
}

func TestStoreRejectsAmbiguousOrOversizedDocuments(t *testing.T) {
	now := time.Date(2026, 7, 15, 8, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "unknown field", raw: `{"version":1,"hints":[],"secret":"x"}`, want: "unknown field"},
		{name: "duplicate key", raw: `{"version":1,"version":1,"hints":[]}`, want: "duplicate object key"},
		{name: "unsupported version", raw: `{"version":2,"hints":[]}`, want: "unsupported"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "known_devices.json")
			if err := os.WriteFile(path, []byte(test.raw), 0o600); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
			store := storeWithClock(path, now)
			if _, err := store.Load(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Load() error = %v, want %q", err, test.want)
			}
		})
	}

	path := filepath.Join(t.TempDir(), "oversized.json")
	if err := os.WriteFile(path, make([]byte, maxStateBytes+1), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	store := storeWithClock(path, now)
	if _, err := store.Load(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized Load() error = %v", err)
	}
}

func TestStoreReturnsValidHintsButRejectsDuplicateIdentityAndUnsafeRoutes(t *testing.T) {
	now := time.Date(2026, 7, 15, 8, 0, 0, 0, time.UTC)
	valid := validHint(now)
	duplicate := valid
	duplicate.Host = "192.168.1.21"
	duplicate.IPPTarget.Host = duplicate.Host
	unsafe := validHint(now)
	unsafe.Serial = "UNSAFE"
	unsafe.IPPTarget.ResourcePath = "../admin"
	other := validHint(now)
	other.Serial = "OTHER"
	other.Host = "192.168.1.22"
	other.IPPTarget.Host = other.Host

	raw, err := json.Marshal(stateFile{
		Version: formatVersion,
		Hints:   []Hint{valid, duplicate, unsafe, other},
	})
	if err != nil {
		t.Fatalf("marshal test state: %v", err)
	}
	path := filepath.Join(t.TempDir(), "known_devices.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	store := storeWithClock(path, now)
	hints, loadErr := store.Load()
	if loadErr == nil || !strings.Contains(loadErr.Error(), "duplicate") || !strings.Contains(loadErr.Error(), "IPP route") {
		t.Fatalf("Load() warning = %v", loadErr)
	}
	if len(hints) != 1 || hints[0].Serial != "OTHER" {
		t.Fatalf("Load() partial hints = %+v", hints)
	}
}

func TestStoreDiscardsFutureCounterAndSupplyTimestamps(t *testing.T) {
	now := time.Date(2026, 7, 15, 8, 0, 0, 0, time.UTC)
	hint := validHint(now)
	hint.LastCounterAt = now.Add(24 * time.Hour)
	hint.LastSupplyAt = now.Add(24 * time.Hour)
	raw, err := json.Marshal(stateFile{Version: formatVersion, Hints: []Hint{hint}})
	if err != nil {
		t.Fatalf("marshal test state: %v", err)
	}
	path := filepath.Join(t.TempDir(), "known_devices.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	store := storeWithClock(path, now)
	hints, loadErr := store.Load()
	if loadErr == nil || !strings.Contains(loadErr.Error(), "timestamp discarded") {
		t.Fatalf("Load() warning = %v", loadErr)
	}
	if len(hints) != 1 || !hints[0].LastCounterAt.IsZero() || !hints[0].LastSupplyAt.IsZero() {
		t.Fatalf("future timestamps were retained: %+v", hints)
	}
}

func TestStorePersistsHealthyHintsWhenAnotherHintIsMalformed(t *testing.T) {
	now := time.Date(2026, 7, 15, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "known_devices.json")
	store := storeWithClock(path, now)
	healthy := validHint(now)
	malformed := validHint(now)
	malformed.Serial = "MALFORMED"
	malformed.SysDescr = strings.Repeat("x", 1025)

	saveErr := store.Save([]Hint{malformed, healthy})
	if saveErr == nil || !strings.Contains(saveErr.Error(), "sys_descr") {
		t.Fatalf("Save() warning = %v", saveErr)
	}
	if _, ok := saveErr.(*SaveWarning); !ok {
		t.Fatalf("Save() error type = %T, want *SaveWarning", saveErr)
	}
	if warning := saveErr.(*SaveWarning); warning.Omitted() != 1 {
		t.Fatalf("SaveWarning.Omitted() = %d, want 1", warning.Omitted())
	}
	hints, loadErr := store.Load()
	if loadErr != nil || len(hints) != 1 || hints[0].Serial != healthy.Serial {
		t.Fatalf("Load() after partial save = %+v, %v", hints, loadErr)
	}
}

func TestStorePreservesPreviousFileWhenEveryNonEmptyInputIsRejected(t *testing.T) {
	now := time.Date(2026, 7, 15, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "known_devices.json")
	store := storeWithClock(path, now)
	healthy := validHint(now)
	if err := store.Save([]Hint{healthy}); err != nil {
		t.Fatalf("initial Save() error = %v", err)
	}
	malformed := healthy
	malformed.Host = "127.0.0.1"
	if err := store.Save([]Hint{malformed}); err == nil {
		t.Fatal("malformed Save() unexpectedly succeeded")
	}
	hints, loadErr := store.Load()
	if loadErr != nil || len(hints) != 1 || hints[0].Serial != healthy.Serial {
		t.Fatalf("previous file was not preserved: %+v, %v", hints, loadErr)
	}
}

func validHint(now time.Time) Hint {
	return Hint{
		Serial: "SERIAL-1", Manufacturer: "Kyocera", Model: "TASKalfa",
		Host: "192.168.1.20", SNMPAvailable: true, SNMPVersion: snmp.V2c,
		CommunityIndex: 0, IdentitySource: "snmp",
		IPPTarget:  Target{Host: "192.168.1.20", ResourcePath: "/ipp/print"},
		LastSeenAt: now.Add(-time.Minute), CounterPending: true, SupplyPending: true,
	}
}

func storeWithClock(path string, now time.Time) *Store {
	return &Store{path: path, now: func() time.Time { return now }}
}
