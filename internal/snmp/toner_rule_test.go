package snmp

import "testing"

func TestCanonicalTonerColorShapeRule(t *testing.T) {
	pct := int16(50)
	toner := func(color string) Supply { return Supply{Class: "toner", Color: color, Pct: &pct} }
	kcmy := []Supply{toner("Black"), toner("Cyan"), toner("Magenta"), toner("Yellow")}
	tests := []struct {
		name     string
		supplies []Supply
		want     tonerSnapshotShape
	}{
		{"empty", nil, tonerSnapshotInvalid},
		{"mono", []Supply{toner("black")}, tonerSnapshotBlackOnly},
		{"mono with drum", []Supply{toner("black"), {Class: "drum", Color: "cyan"}}, tonerSnapshotBlackOnly},
		{"kcmy", kcmy, tonerSnapshotKCMY},
		{"missing yellow", kcmy[:3], tonerSnapshotInvalid},
		{"no black", kcmy[1:], tonerSnapshotInvalid},
		{"spot color", append(append([]Supply(nil), kcmy...), toner("Red")), tonerSnapshotInvalid},
		{"abbreviation", []Supply{toner("k")}, tonerSnapshotInvalid},
		{"duplicate color", []Supply{toner("black"), toner("Black")}, tonerSnapshotInvalid},
	}
	for _, tt := range tests {
		if got := canonicalTonerColorShape(tt.supplies); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
	mono := []Supply{toner("black")}
	if completeBuiltinTonerSnapshot(mono, DeviceColorModeUnknown) || !completeBuiltinTonerSnapshot(mono, DeviceColorModeMonochromeCertified) {
		t.Error("builtin mono rule changed")
	}
	if !completeDefinedTonerSnapshot(mono, DeviceColorModeUnknown) || completeDefinedTonerSnapshot(mono, DeviceColorModeColorCertified) {
		t.Error("defined mono rule changed")
	}
	if !completeBuiltinTonerSnapshot(kcmy, DeviceColorModeUnknown) || completeBuiltinTonerSnapshot(kcmy, DeviceColorModeMonochromeCertified) {
		t.Error("builtin kcmy rule changed")
	}
}
