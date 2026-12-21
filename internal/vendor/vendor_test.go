package vendor

import "testing"

func TestPENFromSysObjectID(t *testing.T) {
	cases := map[string]int{
		"1.3.6.1.4.1.367.1.1.1.1": 367,
		".1.3.6.1.4.1.11.2.3.9":   11,
		"1.3.6.1.4.1.1347":        1347,
		"1.3.6.1.4.1.1602.4.7":    1602,
	}
	for oid, want := range cases {
		got, ok := PENFromSysObjectID(oid)
		if !ok || got != want {
			t.Errorf("PENFromSysObjectID(%q) = (%d,%v), want %d", oid, got, ok, want)
		}
	}
	for _, bad := range []string{"", "1.3.6.1.2.1.1.1", "1.3.6.1.4.1.x", "not-an-oid"} {
		if _, ok := PENFromSysObjectID(bad); ok {
			t.Errorf("PENFromSysObjectID(%q) should fail", bad)
		}
	}
}

func TestDetectByPEN(t *testing.T) {
	cases := map[string]string{
		"1.3.6.1.4.1.367.1.1":   "Ricoh",
		"1.3.6.1.4.1.1347.1":    "Kyocera",
		"1.3.6.1.4.1.11.2.3.9":  "HP",
		"1.3.6.1.4.1.1602.4.7":  "Canon",
		"1.3.6.1.4.1.18334.1.1": "Konica Minolta",
		"1.3.6.1.4.1.2435.2":    "Brother",
	}
	for oid, want := range cases {
		if got := Detect(oid, ""); got != want {
			t.Errorf("Detect(%q) = %q, want %q", oid, got, want)
		}
	}
}

func TestDetectTreatsPEN4634AsVCONNotKonica(t *testing.T) {
	if got := Detect("1.3.6.1.4.1.4634.1", "VCON ViGO"); got != "" {
		t.Errorf("VCON PEN detected as %q, want no vendor", got)
	}
	if got := Detect("1.3.6.1.4.1.2590.1", ""); got != "Minolta" {
		t.Errorf("legacy Minolta PEN = %q, want Minolta", got)
	}
	if got := Detect("1.3.6.1.4.1.4634.1", "KONICA 7145"); got != "Konica" {
		t.Errorf("Konica sysDescr on an unknown PEN = %q, want Konica", got)
	}
}

func TestDetectFallsBackToSysDescr(t *testing.T) {
	if got := Detect("1.3.6.1.4.1.99999.1", "KYOCERA TASKalfa 3253ci"); got != "Kyocera" {
		t.Errorf("descr fallback = %q, want Kyocera", got)
	}
	if got := Detect("", "KONICA MINOLTA bizhub C300i"); got != "Konica Minolta" {
		t.Errorf("compound brand = %q, want Konica Minolta", got)
	}
	if got := Detect("", "Hewlett-Packard HP LaserJet"); got != "HP" {
		t.Errorf("hp descr = %q, want HP", got)
	}
	if got := Detect("", "HP LaserJet Enterprise M611"); got != "HP" {
		t.Errorf("IPP HP make/model = %q, want HP", got)
	}
	if got := Detect("1.3.6.1.4.1.20998.0.0.0.0", "Honeywell PX4ie;A10.15.018207"); got != "Honeywell" {
		t.Errorf("Honeywell label printer = %q, want Honeywell", got)
	}
	if got := Detect("1.3.6.1.4.1.99999", "Totally Unknown Device"); got != "" {
		t.Errorf("unknown = %q, want empty", got)
	}
}

func TestDetectByPENIncludesDellAsLexmark(t *testing.T) {
	cases := map[string]string{
		"1.3.6.1.4.1.2385.1.1":  "Sharp",
		"1.3.6.1.4.1.1129.2.3":  "Toshiba",
		"1.3.6.1.4.1.2001.1.1":  "OKI",
		"1.3.6.1.4.1.40093.1.1": "Pantum",
		"1.3.6.1.4.1.674.10898": "Lexmark",
		"1.3.6.1.4.1.641.2":     "Lexmark",
	}
	for oid, want := range cases {
		if got := Detect(oid, ""); got != want {
			t.Errorf("Detect(%q) = %q, want %q", oid, got, want)
		}
	}
}

func TestDetectRebadgesByDescr(t *testing.T) {
	cases := map[string]string{
		"UTAX P-C3066i MFP":       "Kyocera",
		"TRIUMPH-ADLER 3206ci":    "Kyocera",
		"Develop ineo+ 360i":      "Konica Minolta",
		"Savin MP C3004":          "Ricoh",
		"Gestetner MP 2014":       "Ricoh",
		"NRG/Nashuatec something": "Ricoh",
		"OKI MC563":               "OKI",
		"SHARP MX-3071":           "Sharp",
	}
	for descr, want := range cases {
		if got := Detect("1.3.6.1.4.1.99999.7", descr); got != want {
			t.Errorf("Detect(descr=%q) = %q, want %q", descr, got, want)
		}
	}
}

func TestDetectMatchesHPOnlyAsALeadingWord(t *testing.T) {
	cases := map[string]string{
		"HP":                         "HP",
		"HP LaserJet M404dn":         "HP",
		"hp Color LaserJet":          "HP",
		"Ashpool print server":       "",
		"HPC cluster node":           "",
		"Lexmark MS610dn with HP UI": "Lexmark",
	}
	for descr, want := range cases {
		if got := Detect("", descr); got != want {
			t.Errorf("Detect(%q) = %q, want %q", descr, got, want)
		}
	}
}

func TestDetectPrefersAFullBrandOverOKI(t *testing.T) {
	if got := Detect("", "TOSHIBA e-STUDIO2010AC, engine by OKI"); got != "Toshiba" {
		t.Errorf("Detect = %q, want Toshiba", got)
	}
}
