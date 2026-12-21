package ipp

import "testing"

func TestCompleteTonerSnapshotAcceptsOnlyCompleteTonerSets(t *testing.T) {
	yes, no := true, false
	toner := func(color, name string) Supply { return Supply{Class: "toner", Color: color, Name: name} }
	kcmy := []Supply{toner("black", "K"), toner("cyan", "C"), toner("magenta", "M"), toner("yellow", "Y")}
	tests := []struct {
		name     string
		supplies []Supply
		color    *bool
		want     bool
	}{
		{"empty", nil, nil, true},
		{"mono black nil", []Supply{toner("black", "K")}, nil, false},
		{"mono black proven mono", []Supply{toner("Black", "K")}, &no, true},
		{"mono black proven color", []Supply{toner("black", "K")}, &yes, false},
		{"kcmy nil", kcmy, nil, true},
		{"kcmy true", kcmy, &yes, true},
		{"kcmy false", kcmy, &no, false},
		{"missing yellow", kcmy[:3], nil, false},
		{"no black", kcmy[1:], nil, false},
		{"spot color", append(append([]Supply(nil), kcmy...), toner("red", "R")), nil, false},
		{"abbreviation rejected", []Supply{toner("k", "K")}, &no, false},
		{"duplicate identity", []Supply{toner("black", "K"), toner("black", "K")}, &no, false},
		{"two blacks distinct names", []Supply{toner("black", "K1"), toner("black", "K2")}, &no, true},
		{"only non-toner", []Supply{{Class: "drum", Color: "black"}}, &no, false},
	}
	for _, tt := range tests {
		if got := completeTonerSnapshot(tt.supplies, tt.color); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}
