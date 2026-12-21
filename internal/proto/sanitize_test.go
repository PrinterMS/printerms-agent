package proto

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSanitizeIdentityText(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"HP LaserJet\tM404", "HP LaserJet M404"},
		{"  RICOH\x1b[31m IM C3000\x7f ", "RICOH [31m IM C3000"},
		{"Canon\u202eiR\u0085ADV", "Canon iR ADV"},
		{"bad\xffutf8", "badutf8"},
		{"", ""},
	} {
		if got := SanitizeIdentityText(tc.in, 512); got != tc.want {
			t.Errorf("SanitizeIdentityText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	long := strings.Repeat("é", 400)
	got := SanitizeIdentityText(long, 511)
	if len(got) > 511 || !utf8.ValidString(got) {
		t.Fatalf("cut is %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
}

func TestSanitizedDeviceRefPassesValidation(t *testing.T) {
	ref := SanitizeDeviceRef(DeviceRef{
		Serial: "S1", Manufacturer: strings.Repeat("m", 300), Model: "HP\tLaserJet " + strings.Repeat("x", 600),
		Firmware: "fw\x00 1.0", Hostname: "host\n",
	})
	total := int64(10)
	batch := TelemetryBatch{BatchID: "b", Kind: KindCounters, Counters: []CounterReading{{Device: ref, CapturedAt: time.Now(), Total: &total}}}
	if err := batch.Validate(); err != nil {
		t.Fatalf("sanitized identity failed validation: %v", err)
	}
}

func TestWithoutInvalidRecordsKeepsOtherDevices(t *testing.T) {
	total := int64(10)
	now := time.Now()
	batch := TelemetryBatch{BatchID: "b", Kind: KindCounters, Counters: []CounterReading{
		{Device: DeviceRef{Serial: "GOOD-1"}, CapturedAt: now, Total: &total},
		{Device: DeviceRef{Serial: "BAD", Model: "tab\there"}, CapturedAt: now, Total: &total},
		{Device: DeviceRef{Serial: "GOOD-2"}, CapturedAt: now, Total: &total},
	}}
	if batch.Validate() == nil {
		t.Fatal("test batch must start invalid")
	}
	filtered, dropped := batch.WithoutInvalidRecords()
	if len(dropped) != 1 || len(filtered.Counters) != 2 {
		t.Fatalf("dropped %d, kept %d; want 1 and 2", len(dropped), len(filtered.Counters))
	}
	if err := filtered.Validate(); err != nil {
		t.Fatalf("filtered batch invalid: %v", err)
	}
	if len(batch.Counters) != 3 {
		t.Fatal("WithoutInvalidRecords modified the caller's slice")
	}
}

func colourSupplyRows(serial string, at time.Time, colours ...string) []SupplyReading {
	rows := make([]SupplyReading, 0, len(colours))
	for _, colour := range colours {
		rows = append(rows, SupplyReading{
			Device: DeviceRef{Serial: serial}, CapturedAt: at,
			SupplyName: colour + " toner", SupplyClass: "toner", Color: colour, Status: "unknown",
		})
	}
	return rows
}

func TestWithoutInvalidRecordsKeepsWholeColourSnapshot(t *testing.T) {
	now := time.Now()
	total := int64(10)
	batch := TelemetryBatch{BatchID: "b", Kind: KindSupplies,
		Supplies: colourSupplyRows("COLOUR", now, "black", "cyan", "magenta", "yellow"),
		Counters: []CounterReading{{Device: DeviceRef{Serial: "STRAY"}, CapturedAt: now, Total: &total}},
	}
	if batch.Validate() == nil {
		t.Fatal("test batch must start invalid")
	}
	filtered, dropped := batch.WithoutInvalidRecords()
	if len(dropped) != 1 {
		t.Fatalf("dropped %d errors, want 1: %v", len(dropped), dropped)
	}
	if len(filtered.Supplies) != 4 || len(filtered.Counters) != 0 {
		t.Fatalf("kept %d supplies and %d counters, want 4 and 0", len(filtered.Supplies), len(filtered.Counters))
	}
	if err := filtered.Validate(); err != nil {
		t.Fatalf("filtered batch invalid: %v", err)
	}
}

func TestWithoutInvalidRecordsDropsIncompleteSnapshotWhole(t *testing.T) {
	now := time.Now()
	good := colourSupplyRows("GOOD", now, "black", "cyan", "magenta", "yellow")
	bad := colourSupplyRows("BAD", now, "cyan", "magenta", "yellow")
	var supplies []SupplyReading
	for i := range bad {
		supplies = append(supplies, good[i], bad[i])
	}
	supplies = append(supplies, good[3])
	batch := TelemetryBatch{BatchID: "b", Kind: KindSupplies, Supplies: supplies}
	filtered, dropped := batch.WithoutInvalidRecords()
	if len(dropped) != 1 {
		t.Fatalf("dropped %d errors, want 1: %v", len(dropped), dropped)
	}
	if len(filtered.Supplies) != 4 {
		t.Fatalf("kept %d supplies, want 4", len(filtered.Supplies))
	}
	for i, row := range filtered.Supplies {
		if row.Device.Serial != "GOOD" || row.Color != good[i].Color {
			t.Fatalf("row %d = %s/%s, want GOOD/%s", i, row.Device.Serial, row.Color, good[i].Color)
		}
	}
	if err := filtered.Validate(); err != nil {
		t.Fatalf("filtered batch invalid: %v", err)
	}
	if len(batch.Supplies) != 7 {
		t.Fatal("WithoutInvalidRecords modified the caller's slice")
	}
}

func FuzzSanitizeDeviceRef(f *testing.F) {
	for _, seed := range []string{"HP LaserJet\tM404", "\x00\x1b\u202e", strings.Repeat("ű", 300), "\xff\xfe"} {
		f.Add(seed, seed)
	}
	f.Fuzz(func(t *testing.T, model, manufacturer string) {
		ref := SanitizeDeviceRef(DeviceRef{Serial: "S", Model: model, Manufacturer: manufacturer, Firmware: model, Hostname: manufacturer})
		total := int64(1)
		batch := TelemetryBatch{BatchID: "b", Kind: KindCounters, Counters: []CounterReading{{Device: ref, CapturedAt: time.Now(), Total: &total}}}
		if err := batch.Validate(); err != nil {
			t.Fatalf("sanitized ref invalid: %v (model %q)", err, ref.Model)
		}
		if again := SanitizeDeviceRef(ref); again != ref {
			t.Fatalf("sanitizing is not idempotent: %q -> %q", ref.Model, again.Model)
		}
	})
}
