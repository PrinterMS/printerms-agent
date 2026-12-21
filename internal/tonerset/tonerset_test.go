package tonerset

import "testing"

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"Black": Black, " k ": Black, "C": Cyan, "magenta": Magenta, "Y": Yellow,
		"": "", "photo black": "", "red": "",
	} {
		if got := Canonical(in); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", in, got, want)
		}
	}
	if CanonicalName("k") != "" || CanonicalName(" Cyan ") != Cyan {
		t.Error("CanonicalName must accept only full names")
	}
}

func TestComplete(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name   string
		colors []string
		cap    *bool
		want   bool
	}{
		{"mono unknown capability", []string{Black}, nil, false},
		{"mono proven mono", []string{Black}, &no, true},
		{"mono proven color", []string{Black}, &yes, false},
		{"kcmy unknown", []string{Black, Cyan, Magenta, Yellow}, nil, true},
		{"kcmy color", []string{Black, Cyan, Magenta, Yellow}, &yes, true},
		{"kcmy mono", []string{Black, Cyan, Magenta, Yellow}, &no, false},
		{"missing yellow", []string{Black, Cyan, Magenta}, nil, false},
		{"missing black", []string{Cyan, Magenta, Yellow}, nil, false},
		{"empty", nil, &no, false},
		{"unknown names ignored", []string{Black, "red"}, &no, true},
	}
	for _, tt := range tests {
		if got := Complete(tt.colors, tt.cap); got != tt.want {
			t.Errorf("%s: Complete = %v, want %v", tt.name, got, tt.want)
		}
	}
	if Of(Black).HasChromatic() || !Of(Yellow).HasChromatic() || Of(Black, Cyan).KCMY() {
		t.Error("Set predicates wrong")
	}
}
