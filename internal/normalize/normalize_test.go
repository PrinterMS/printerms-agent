package normalize

import (
	"reflect"
	"testing"
)

func pct(v int16) *int16 { return &v }

func TestNormalizeSupplyLevel(t *testing.T) {
	tests := []struct {
		name                     string
		level, maxCapacity, unit int
		wantPct                  *int16
		wantStatus               string
	}{
		{"already percent unit", 73, -2, UnitPercent, pct(73), StatusOK},
		{"invalid direct percent is unknown", 255, -2, UnitPercent, nil, StatusUnknown},
		{"max is 100 (implicit percent)", 5, 100, 7, pct(5), StatusLow},
		{"invalid implicit percent is unknown", 101, 100, 7, nil, StatusUnknown},
		{"count over capacity", 250, 1000, UnitSheets, pct(25), StatusOK},
		{"gram units divide cleanly", 150, 600, UnitTenthsGrams, pct(25), StatusOK},
		{"rounds to nearest", 1, 3, UnitImpressions, pct(33), StatusOK},
		{"rounds half up", 1, 8, UnitImpressions, pct(13), StatusOK},
		{"zero level is out", 0, 1000, UnitSheets, pct(0), StatusOut},
		{"level above capacity is unknown", 1200, 1000, UnitSheets, nil, StatusUnknown},
		{"large exact ratio avoids float precision loss", int(^uint(0) >> 1), int(^uint(0) >> 1), UnitSheets, pct(100), StatusOK},
		{"low boundary at 10", 10, 100, UnitPercent, pct(10), StatusLow},
		{"ok just above low", 11, 100, UnitPercent, pct(11), StatusOK},
		{"level -1 other -> unknown", LevelOther, 1000, UnitSheets, nil, StatusUnknown},
		{"level -2 unknown -> unknown", LevelUnknown, 1000, UnitSheets, nil, StatusUnknown},
		{"level -3 some -> some", LevelSomeRemaining, 1000, UnitSheets, nil, StatusSome},
		{"ricoh -100 empty -> out", LevelRicohEmpty, 1000, UnitSheets, pct(0), StatusOut},
		{"other negative -> unknown", -50, 1000, UnitSheets, nil, StatusUnknown},
		{"unknown max, positive level -> some", 50, -2, UnitSheets, nil, StatusSome},
		{"unknown max, zero level -> out", 0, -2, UnitSheets, pct(0), StatusOut},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NormalizeSupplyLevel(tc.level, tc.maxCapacity, tc.unit)
			if !equalPct(got.Pct, tc.wantPct) {
				t.Errorf("pct = %v, want %v", deref(got.Pct), deref(tc.wantPct))
			}
			if got.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q", got.Status, tc.wantStatus)
			}
			if got.Pct != nil && (*got.Pct < 0 || *got.Pct > 100) {
				t.Errorf("pct %d out of [0,100]", *got.Pct)
			}
		})
	}
}

func TestStatusFromPct(t *testing.T) {
	cases := map[int16]string{0: StatusOut, 1: StatusLow, 10: StatusLow, 11: StatusOK, 100: StatusOK}
	for p, want := range cases {
		if got := StatusFromPct(p); got != want {
			t.Errorf("StatusFromPct(%d) = %q, want %q", p, got, want)
		}
	}
}

func TestPrinterStatusName(t *testing.T) {
	if PrinterStatusName(3) != "idle" || PrinterStatusName(4) != "printing" {
		t.Fatal("printer status names wrong")
	}
	if PrinterStatusName(99) != "unknown" {
		t.Fatal("unknown status should map to 'unknown'")
	}
}

func TestDecodeErrorState(t *testing.T) {
	got := DecodeErrorState([]byte{0x20 | 0x04, 0x08})
	want := []string{"lowToner", "jammed", "outputFull"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DecodeErrorState = %v, want %v", got, want)
	}

	if len(DecodeErrorState(nil)) != 0 {
		t.Fatal("nil error state should decode to no errors")
	}
	if got := DecodeErrorState([]byte{0x10}); !reflect.DeepEqual(got, []string{"noToner"}) {
		t.Fatalf("noToner decode = %v", got)
	}
}

func TestDecodeErrorStateReadsHexText(t *testing.T) {
	cases := map[string][]string{
		"00 00": nil,
		"0000":  nil,
		"10 08": {"noToner", "outputFull"},
		"20 28": {"lowToner", "markerSupplyMissing", "outputFull"},
	}
	for text, want := range cases {
		if got := DecodeErrorState([]byte(text)); !reflect.DeepEqual(got, want) {
			t.Errorf("DecodeErrorState(%q) = %v, want %v", text, got, want)
		}
	}
	if got := DecodeErrorState([]byte("00")); !reflect.DeepEqual(got, []string{"lowToner", "noToner", "markerSupplyMissing", "outputNearFull"}) {
		t.Errorf("DecodeErrorState(\"00\") = %v", got)
	}
}

func equalPct(a, b *int16) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func deref(p *int16) any {
	if p == nil {
		return nil
	}
	return *p
}
