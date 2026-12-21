package proto

import (
	"testing"
	"time"
)

func TestSupplySnapshotNeedsTonerAndACompleteColorSet(t *testing.T) {
	at := time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)
	readings := func(classColors ...[2]string) []SupplyReading {
		var out []SupplyReading
		for i, classColor := range classColors {
			out = append(out, SupplyReading{
				Device: DeviceRef{Serial: "S1"}, CapturedAt: at,
				SupplyClass: classColor[0], Color: classColor[1], SupplyName: string(rune('a' + i)),
			})
		}
		return out
	}
	toner := func(color string) [2]string { return [2]string{"toner", color} }
	tests := []struct {
		name   string
		in     []SupplyReading
		wantOK bool
	}{
		{"mono black", readings(toner("black")), true},
		{"mono abbreviation", readings(toner("K")), true},
		{"unknown color only", readings(toner("red")), true},
		{"kcmy abbreviations", readings(toner("k"), toner("c"), toner("m"), toner("y")), true},
		{"kcmy plus spot", readings(toner("black"), toner("cyan"), toner("magenta"), toner("yellow"), toner("red")), true},
		{"missing yellow", readings(toner("black"), toner("cyan"), toner("magenta")), false},
		{"chromatic without black", readings(toner("cyan"), toner("magenta"), toner("yellow")), false},
		{"empty class counts as toner", readings([2]string{"", "cyan"}), false},
		{"drum chromatic ignored", readings(toner("black"), [2]string{"drum", "cyan"}), true},
		{"no toner", readings([2]string{"drum", "black"}), false},
	}
	for _, tt := range tests {
		if err := validateSupplySnapshotShapes(tt.in); (err == nil) != tt.wantOK {
			t.Errorf("%s: err = %v, want ok %v", tt.name, err, tt.wantOK)
		}
	}
}
