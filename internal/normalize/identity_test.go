package normalize

import "testing"

func TestPrinterModel(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"8.0.4", ""},
		{"Firmware 1.2", ""},
		{"Ricoh IMC 3000 / Firmware Version 1.23 / serial 123", "Ricoh IMC 3000"},
		{"HP LaserJet; JDI JETDIRECT; firmware revision 20250101", "HP LaserJet"},
		{"HP LaserJet M404/M405", "HP LaserJet M404/M405"},
		{"Ricoh IM C3000 / 1.23 / other", "Ricoh IM C3000"},
		{"Ricoh IMC 3000 / controller details", "Ricoh IMC 3000"},
		{"KYOCERA TASKalfa 3253ci", "KYOCERA TASKalfa 3253ci"},
		{"HP LaserJet (Firmware: 2.4)", "HP LaserJet"},
	} {
		if got := PrinterModel(test.input); got != test.want {
			t.Errorf("%q: got %q want %q", test.input, got, test.want)
		}
	}
}

func TestPrinterFirmware(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"Ricoh IM C3000 Firmware Version: 1.23", "1.23"},
		{"HP LaserJet FIRMWARE REVISION 20250101", "20250101"},
		{"Printer FW: A.12-3", "A.12-3"},
		{"Printer firmware unknown", ""},
		{"Ricoh IM C3000", ""},
		{"RICOH IM C3000 1.07 / RICOH Network Printer C model / RICOH Network Scanner C model", "1.07"},
		{"RICOH IM 550 8.0.4 / RICOH Network Printer C model", "8.0.4"},
		{"RICOH MP C3004ex 1.12 / RICOH Network Printer C model", "1.12"},
		{"Canon MF460 Series /P", ""},
		{"HP LaserJet M404 / M405", ""},
		{"Printer 2.0 / something", ""},
	} {
		if got := PrinterFirmware(test.input); got != test.want {
			t.Errorf("%q: got %q want %q", test.input, got, test.want)
		}
	}
}
