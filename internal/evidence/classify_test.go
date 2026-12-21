package evidence

import (
	"slices"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func testClassifier() Classifier {
	return NewClassifier(boundary.NewLabeler(make([]byte, boundary.LabelKeyBytes), true))
}

func byOID(bindings []Binding) map[string]Binding {
	out := map[string]Binding{}
	for _, b := range bindings {
		out[b.OID] = b
	}
	return out
}

func TestValueClassesFollowTheTypeAndTheCompiledLists(t *testing.T) {
	bindings := byOID(testClassifier().Bindings([]snmp.Value{
		text("1.3.6.1.2.1.1.4.0", "admin@example.com"),
		text("1.3.6.1.2.1.1.6.0", "Room 12"),
		{OID: "1.3.6.1.2.1.2.2.1.6.1", Type: snmp.TypeOctetString, Bytes: []byte{0, 0, 0x5e, 0, 0x53, 1}},
		text("1.3.6.1.2.1.43.5.1.1.17.1", "Z999ZZ00001"),
		text("1.3.6.1.2.1.43.5.1.1.17.2", "see https://192.0.2.50/"),
		text("1.3.6.1.2.1.43.5.1.1.17.3", ""),
		text("1.3.6.1.4.1.2699.1.2.1.2.1.1.3.1", "MFG:RICOH;MDL:MP 501;CMD:PJL,PCL;SN:Z999ZZ00001;DES:Front desk;"),
		{OID: "1.3.6.1.2.1.25.3.5.1.2.1", Type: snmp.TypeOctetString, Bytes: []byte{0x04, 0x80}},
		{OID: "1.3.6.1.2.1.25.3.5.1.2.2", Type: snmp.TypeOctetString},
		text("1.3.6.1.2.1.43.18.1.1.8.1.1", "Call Kovács Péter at +36 1 555 0100"),
		text("1.3.6.1.2.1.43.18.1.1.8.1.2", "SC542 jam"),
		text("1.3.6.1.2.1.43.18.1.1.8.1.3", "paper jam"),
		{OID: "1.3.6.1.2.1.43.10.2.1.4.1.1", Type: snmp.TypeCounter64, Overflow: true},
		{OID: "1.3.6.1.2.1.43.10.2.1.4.1.2", Type: snmp.TypeIPAddress, Bytes: []byte("192.0.2.1")},
		objectID("1.3.6.1.2.1.25.3.2.1.4.1", "not an oid"),
		text("1.3.6.1.2.1.43.8.2.1.18.1.1", "Tray 1"),
	}))
	want := map[string]string{
		"1.3.6.1.2.1.1.4.0":                "redacted/class",
		"1.3.6.1.2.1.1.6.0":                "redacted/class",
		"1.3.6.1.2.1.2.2.1.6.1":            "id/00005e005301",
		"1.3.6.1.2.1.43.5.1.1.17.1":        "id/Z999ZZ00001",
		"1.3.6.1.2.1.43.5.1.1.17.2":        "redacted/address",
		"1.3.6.1.2.1.43.5.1.1.17.3":        "redacted/class",
		"1.3.6.1.4.1.2699.1.2.1.2.1.1.3.1": "id/MFG:RICOH;MDL:MP 501;CMD:PJL,PCL;SN:Z999ZZ00001;",
		"1.3.6.1.2.1.25.3.5.1.2.1":         "hex/0480",
		"1.3.6.1.2.1.25.3.5.1.2.2":         "redacted/class",
		"1.3.6.1.2.1.43.18.1.1.8.1.1":      "redacted/address",
		"1.3.6.1.2.1.43.18.1.1.8.1.2":      "code/SC542",
		"1.3.6.1.2.1.43.18.1.1.8.1.3":      "redacted/class",
		"1.3.6.1.2.1.43.10.2.1.4.1.1":      "redacted/overflow",
		"1.3.6.1.2.1.43.10.2.1.4.1.2":      "redacted/class",
		"1.3.6.1.2.1.25.3.2.1.4.1":         "redacted/class",
		"1.3.6.1.2.1.43.8.2.1.18.1.1":      "redacted/class",
	}
	for oid, expected := range want {
		b, ok := bindings[oid]
		got := b.Class + "/" + b.Why
		switch {
		case b.Str != nil:
			got = b.Class + "/" + *b.Str
		case len(b.Codes) > 0:
			got = b.Class + "/" + strings.Join(b.Codes, ",")
		}
		if !ok || got != expected {
			t.Errorf("%s = %q, want %q (%+v)", oid, got, expected, b)
		}
	}
	if b := bindings["1.3.6.1.2.1.43.18.1.1.8.1.1"]; b.Tag != TagOctetString {
		t.Errorf("an address-redacted value keeps the string tag: %+v", b)
	}
}

func TestSystemDescriptionIsNormalizedWithheldWithAnAddressAndCutTo255Bytes(t *testing.T) {
	long := "Office printer " + strings.Repeat("ő", 200)
	cases := map[string]string{
		"HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012":                   "id/HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012",
		"HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24000033,CIDATE 06/26/2020": "id/HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24000033,CIDATE 06/26/2020",
		"Lexmark CX622ade version CXTPC.230.218 kernel 4.11.12":                                       "id/Lexmark CX622ade version CXTPC.230.218 kernel 4.11.12",
		"Printer on mfp-3.office.example.com":                                                         "redacted/address",
		"Spool /var/spool/cups":                                                                       "redacted/address",
		"RICOH IM C3000 1.07 / RICOH   Network Printer C model":                                       "id/RICOH IM C3000 1.07 / RICOH Network Printer C model",
		"Printer at 192.0.2.44, owner Z999ZZ00012345":                                                 "redacted/address",
		"KYOCERA printer of kovacs@example.com":                                                       "redacted/address",
		`Scan to C:\Users\Scans`:                                                                      "redacted/address",
		"Brother NC-8800w, Firmware Ver.Q":                                                            "id/Brother NC-8800w, Firmware Ver.Q",
		long:                                                                                          "id/" + truncate(long, MaxIdentityBytes),
	}
	for in, want := range cases {
		b := testClassifier().Bindings([]snmp.Value{text("1.3.6.1.2.1.1.1.0", in)})[0]
		got := b.Class + "/" + b.Why
		if b.Str != nil {
			got = b.Class + "/" + *b.Str
		}
		if got != want || (b.Str != nil && len(*b.Str) > MaxIdentityBytes) {
			t.Errorf("sysDescr %q = %q, want %q", in, got, want)
		}
	}
}

func TestLabelsNeedACounterBesideThemInTheSameRow(t *testing.T) {
	values := []snmp.Value{
		text("1.3.6.1.4.1.367.3.2.1.2.24.1.1.3.1", "Kovács Péter"),
		integer("1.3.6.1.4.1.367.3.2.1.2.24.1.1.5.1", snmp.TypeInteger, 2345),
		text("1.3.6.1.4.1.367.3.2.1.2.24.1.1.3.2", "Total"),
		integer("1.3.6.1.4.1.367.3.2.1.2.24.1.1.5.2", snmp.TypeTimeTicks, 7),
		text("1.3.6.1.4.1.367.3.2.1.2.19.5.1.6.1", "Total"),
		integer("1.3.6.1.4.1.367.3.2.1.2.19.5.1.9.1", snmp.TypeCounter32, 123456),
		text("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner S/N :CRUM-Z999ZZ00012"),
		integer("1.3.6.1.2.1.43.11.1.1.9.1.1", snmp.TypeInteger, 40),
		text("1.3.6.1.2.1.43.11.1.1.6.1.2", "Toner www.example.com/order"),
		integer("1.3.6.1.2.1.43.11.1.1.9.1.2", snmp.TypeInteger, 40),
	}
	bindings := byOID(testClassifier().Bindings(values))
	if b := bindings["1.3.6.1.4.1.367.3.2.1.2.24.1.1.3.1"]; b.Class != boundary.ClassLabel || b.Label == nil || b.Label.Hash == "" || b.Label.Clear != nil {
		t.Fatalf("a personal name is hashed: %+v", b)
	}
	if b := bindings["1.3.6.1.4.1.367.3.2.1.2.24.1.1.3.2"]; b.Class != boundary.ClassRedacted {
		t.Fatalf("a time tick is no counter, so the row has no label: %+v", b)
	}
	if b := bindings["1.3.6.1.4.1.367.3.2.1.2.19.5.1.6.1"]; b.Label == nil || b.Label.Clear == nil || *b.Label.Clear != "Total" {
		t.Fatalf("a vocabulary label is clear: %+v", b)
	}
	if b := bindings["1.3.6.1.2.1.43.11.1.1.6.1.1"]; b.Label == nil || b.Label.Clear == nil || *b.Label.Clear != "Black Toner S/N :#" {
		t.Fatalf("the Xerox supply serial is masked out of the label: %+v", b)
	}
	if b := bindings["1.3.6.1.2.1.43.11.1.1.6.1.2"]; b.Class != boundary.ClassRedacted || b.Why != WhyAddress {
		t.Fatalf("a link in a label withholds it: %+v", b)
	}
	for _, b := range bindings {
		if b.Label != nil && b.Label.Clear != nil && strings.Contains(*b.Label.Clear, "Z999ZZ00012") {
			t.Fatalf("serial leaked: %+v", b)
		}
	}
}

func TestBindingsAreSortedAndUnique(t *testing.T) {
	bindings := testClassifier().Bindings([]snmp.Value{
		integer("1.3.6.1.2.1.43.10.2.1.4.1.10", snmp.TypeCounter32, 2),
		integer("1.3.6.1.2.1.43.10.2.1.4.1.9", snmp.TypeCounter32, 1),
		integer("1.3.6.1.2.1.43.10.2.1.4.1.9", snmp.TypeCounter32, 3),
		{OID: "bad", Type: snmp.TypeInteger},
	})
	if len(bindings) != 2 || bindings[0].OID != "1.3.6.1.2.1.43.10.2.1.4.1.9" || *bindings[0].Int != 1 {
		t.Fatalf("bindings = %+v", bindings)
	}
	if ReduceDeviceID("DES:Front desk;") != "" || truncate("ééé", 3) != "é" {
		t.Fatal("device id reduction and rune-safe truncation")
	}
}

func TestIPPValuesKeepOnlyCompiledAttributesAndKnownReasons(t *testing.T) {
	n, low, sheets := int64(123456), int64(-2), int64(98765)
	name, cyan, reason, unknown, owner := "Black Toner", "Kovács Péter", "toner-low-warning", "custom-vendor-reason", "Front desk"
	yes := int64(1)
	values := IPPValues([]printeripp.EvidenceAttribute{
		{Name: "printer-impressions-completed", Values: []printeripp.EvidenceValue{{Int: &n}}},
		{Name: "marker-names", Values: []printeripp.EvidenceValue{{Text: &name}, {Text: &cyan}}},
		{Name: "marker-levels", Values: []printeripp.EvidenceValue{{Int: &low}}},
		{Name: "printer-state-reasons", Values: []printeripp.EvidenceValue{{Text: &reason, Keyword: true}, {Text: &unknown, Keyword: true}}},
		{Name: "printer-media-sheets-completed-col", Values: []printeripp.EvidenceValue{{Members: []printeripp.EvidenceAttribute{
			{Name: "monochrome", Values: []printeripp.EvidenceValue{{Int: &sheets}}},
			{Name: "owner", Values: []printeripp.EvidenceValue{{Text: &owner}}},
		}}}},
		{Name: "color-supported", Values: []printeripp.EvidenceValue{{Int: &yes}}},
	}, boundary.NewLabeler(make([]byte, boundary.LabelKeyBytes), true))
	var got []string
	for _, v := range values {
		switch {
		case v.Int != nil:
			got = append(got, v.Name+"="+strings.Repeat("#", 1))
		case v.Str != nil:
			got = append(got, v.Name+"="+*v.Str)
		}
	}
	want := []string{
		"printer-impressions-completed=#", "marker-names[0]=Black Toner", "marker-levels[0]=#",
		"printer-state-reasons[0]=toner-low-warning", "printer-media-sheets-completed-col.monochrome=#", "color-supported=#",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ipp values = %v", got)
	}
}
