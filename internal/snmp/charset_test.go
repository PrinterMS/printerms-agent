package snmp

import (
	"testing"
	"unicode/utf8"
)

func TestDecodeLegacyText(t *testing.T) {
	raw := "Kifogyott a pap\xedr: 2. adagol\xf3"
	if got := decodeLegacyText(raw); got != "Kifogyott a papír: 2. adagoló" {
		t.Fatalf("cp1250 decode = %q", got)
	}

	for _, s := range []string{"", "SC542-00", "Kifogyott a papír", "Hiba: merevlemez {50105}"} {
		if got := decodeLegacyText(s); got != s {
			t.Fatalf("valid UTF-8 %q rewritten to %q", s, got)
		}
	}

	cases := map[byte]rune{
		0xE1: 'á', 0xE9: 'é', 0xED: 'í', 0xF3: 'ó', 0xF6: 'ö', 0xF5: 'ő',
		0xFA: 'ú', 0xFC: 'ü', 0xFB: 'ű', 0xA0: ' ', 0xAD: '­', 0x81: '�',
	}
	for b, want := range cases {
		got := decodeLegacyText(string([]byte{0xFF, b}))
		if r, _ := utf8.DecodeLastRuneInString(got); r != want {
			t.Fatalf("byte 0x%02X = %q, want %q", b, r, want)
		}
	}

	if s := decodeLegacyText("\x80\x81\xfe\xff\x00abc"); !utf8.ValidString(s) {
		t.Fatalf("decode produced invalid UTF-8: %q", s)
	}

	if got := sanitizeAlertText(raw); got != "Kifogyott a papír: 2. adagoló" {
		t.Fatalf("sanitizeAlertText = %q", got)
	}
}

func TestCapAlertsKeepsFieldService(t *testing.T) {
	alerts := make([]Alert, 0, maxAlertRows+2)
	for i := 0; i < maxAlertRows+1; i++ {
		alerts = append(alerts, Alert{Severity: 4, Training: 3, Description: "benign"})
	}
	alerts = append(alerts, Alert{Severity: 4, Training: 5, Description: "Hiba: merevlemez {50105}"})
	capped, complete := capAlerts(alerts)
	if len(capped) != maxAlertRows {
		t.Fatalf("capped to %d rows, want %d", len(capped), maxAlertRows)
	}
	if complete {
		t.Fatal("capped alert set reported complete")
	}
	if capped[0].Training != 5 {
		t.Fatalf("fieldService row not kept first: %+v", capped[0])
	}
}

func TestStripHPSymbolSet(t *testing.T) {
	model := "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.2.0"
	for _, test := range []struct {
		name, oid string
		raw       []byte
		want      string
	}{
		{"roman-8 prefix", model, []byte("\x01\x15HP LaserJet P2055dn"), "HP LaserJet P2055dn"},
		{"utf-8 prefix with printable low byte", model, []byte("\x02NHP LaserJet"), "HP LaserJet"},
		{"empty object", model, []byte{0x01, 0x15}, ""},
		{"trailing NULs", model, []byte("\x00\x0eABC\x00\x00"), "ABC"},
		{"plain DisplayString", model, []byte("HP LaserJet"), "HP LaserJet"},
		{"control inside text kept raw", model, []byte("\x01\x15A\x07B"), "\x01\x15A\x07B"},
		{"outside the PML tree", "1.3.6.1.2.1.1.1.0", []byte("\x01\x15HP"), "\x01\x15HP"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := string(StripHPSymbolSet(test.oid, test.raw)); got != test.want {
				t.Fatalf("StripHPSymbolSet() = %q, want %q", got, test.want)
			}
		})
	}
}
