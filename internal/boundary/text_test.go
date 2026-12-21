package boundary

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode"
)

func TestMaskHidesConsumableSerialsInSupplyDescriptions(t *testing.T) {
	cases := map[string]string{
		"Black Toner Cartridge; SN Z999ZZ00012345":            "Black Toner Cartridge; SN #",
		"Black Toner [K] Cartridge, PN 006R01659, SN 1234567": "Black Toner [K] Cartridge, PN 006R01659, SN #",
		"Drum Cartridge S/N:XRX99ZZ0042":                      "Drum Cartridge S/N:#",
		"Waste Toner Container 123456":                        "Waste Toner Container #",
		"Cyan Toner TK-5240C":                                 "Cyan Toner TK-5240C",
		"Black Toner MLT-D111S":                               "Black Toner MLT-D111S",
		"Black Toner S/N :CRUM-17080153093":                   "Black Toner S/N :#",
		"Sleep after 30-minute idle":                          "Sleep after 30-minute idle",
		"Toner A4 2026-12":                                    "Toner A4 2026-12",
		"Fuser Unit v1.23.456":                                "Fuser Unit v1.23.456",
		"Black   Toner\t":                                     "Black   Toner\t",
		"":                                                    "",
	}
	for in, want := range cases {
		got, ok := Mask(in)
		if !ok || got != want {
			t.Errorf("Mask(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestMaskWithholdsAddressShapedValuesWhole(t *testing.T) {
	for _, in := range []string{
		"Toner contact ops@example.com", "See http://192.0.2.10/status", "Scan to \\\\filer\\share",
		"Printer 192.0.2.44", "MAC 00:00:5e:00:53:01", "Call +36 1 234 5678", "host printer.example.com",
		"fe80::1 link", "www.example.org", "Toner A4 2026-12-19",
	} {
		if got, ok := Mask(in); ok || got != Withheld {
			t.Errorf("Mask(%q) = %q, %v; want withheld", in, got, ok)
		}
	}
}

func TestMaskAlertKeepsDisplayCodes(t *testing.T) {
	cases := map[string]string{
		"SC542-02 Call service":                 "SC542-02 Call service",
		"Hívja a szervizt C-2557 Z999ZZ0001234": "Hívja a szervizt C-2557 #",
		"call service 1234:5":                   "call service 1234:5",
		"Error {123456} owner A1B2C3D4":         "Error {123456} owner #",
		"E000007-0000 fixing unit":              "E000007-0000 fixing unit",
		"50.FF.FF fuser error":                  "50.FF.FF fuser error",
		"004-302 Xerox 1234567 jam":             "004-302 Xerox # jam",
		"Ready":                                 "Ready",
	}
	for in, want := range cases {
		got, ok := MaskAlert(in)
		if !ok || got != want {
			t.Errorf("MaskAlert(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if got, ok := MaskAlert("SC542 sent to admin@example.com"); ok || got != Withheld {
		t.Errorf("MaskAlert with an e-mail = %q, %v; want withheld", got, ok)
	}
	if got := Codes("C-2557 SC542 E000007-0000 jam 004-302 door 940.01 C-E000"); !reflect.DeepEqual(got, []string{"C-2557", "SC542", "E000007-0000", "004-302"}) {
		t.Errorf("Codes kept %v; want the first four code tokens", got)
	}
	if got := Codes("Call +36 1 234 5678"); got != nil {
		t.Errorf("Codes of a withheld value = %v", got)
	}
}

var (
	serverDigitRun   = regexp.MustCompile(`[0-9]{6,}`)
	notLetterOrDigit = func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }
)

func violatesServerRule(s string) bool {
	if serverDigitRun.MatchString(s) {
		return true
	}
	for _, token := range strings.FieldsFunc(s, notLetterOrDigit) {
		letters, digits := 0, 0
		for _, r := range token {
			if unicode.IsDigit(r) {
				digits++
			} else {
				letters++
			}
		}
		if letters+digits >= 8 && letters >= 2 && digits >= 2 {
			return true
		}
	}
	return Address(s)
}

func TestMaskOutputNeverTripsTheServerLabelRule(t *testing.T) {
	inputs := []string{
		"ABC1-2DEF-34GH", "Toner_ZZ99_99ZZ", "Kit.12AB.34CD", "a1b2c3d4", "1234567", "12-34-56-78",
		"Drum/Z999ZZ00001", "Ünnep99Ünnep99", "x 999999 y", "AB12/CD34/EF56",
	}
	for _, in := range inputs {
		got, ok := Mask(in)
		if ok && violatesServerRule(got) {
			t.Errorf("Mask(%q) = %q still violates the server rule", in, got)
		}
	}
}

func TestLabelGateHashesNamesAndRespectsTheLabelsSwitch(t *testing.T) {
	key := bytes.Repeat([]byte{7}, LabelKeyBytes)
	clear, hashed := NewLabeler(key, true), NewLabeler(key, false)
	if got, ok := clear.Label("Total Black"); !ok || got.Clear == nil || *got.Clear != "Total Black" {
		t.Fatalf("vocabulary label = %+v, %v", got, ok)
	}
	if got, _ := hashed.Label("Total Black"); got.Clear != nil || got.Hash != LabelHash(key, "Total Black") {
		t.Fatalf("labels switch off must hash every label, got %+v", got)
	}
	if got, _ := clear.Label("Kovács Péter"); got.Clear != nil || got.Shape != "Aa Aa" || got.Bytes != 14 {
		t.Fatalf("person name = %+v", got)
	}
	if got, _ := clear.Label("Toner Z999ZZ00012345"); got.Clear == nil || *got.Clear != "Toner #" {
		t.Fatalf("masked vocabulary label = %+v", got)
	}
	if got, _ := clear.Label("Tray 2 A4 11x17 100 %"); got.Clear == nil {
		t.Fatalf("numbers, sizes and punctuation must pass the gate, got %+v", got)
	}
	for _, in := range []string{"", "   ", "ops@example.com", strings.Repeat("toner ", 12)} {
		if got, ok := clear.Label(in); ok {
			t.Errorf("Label(%q) = %+v; want withheld", in, got)
		}
	}
	if got, _ := clear.Label("#"); got.Clear != nil {
		t.Fatalf("a fully masked label must be hashed, got %+v", got)
	}
	if ClearLabel(" a  b ").Clear == nil || *ClearLabel(" a  b ").Clear != "a b" {
		t.Fatal("ClearLabel must normalize")
	}
}

func TestShapeNormalizeAndTextClassifiers(t *testing.T) {
	cases := map[string]string{"Kovács Péter": "Aa Aa", "Pénzügy osztály": "Aa a", "A4/Letter 2": "A9.Aa 9", "  x\t\ty ": "a a"}
	for in, want := range cases {
		if got := Shape(in); got != want {
			t.Errorf("Shape(%q) = %q, want %q", in, got, want)
		}
	}
	if Normalize("e\u0301  x \n") != "é x" {
		t.Fatalf("Normalize = %q", Normalize("e\u0301  x \n"))
	}
	if TextAddress("plain text") || !TextAddress("http://x") || !CodeToken("SC542") || CodeToken("Z999ZZ00001") {
		t.Fatal("text helpers disagree with the contract")
	}
}

func TestVocabularyFileIsSortedFoldedAndFreeOfNames(t *testing.T) {
	words := VocabularyWords()
	if len(words) < 500 || !slices.IsSorted(words) {
		t.Fatalf("vocabulary has %d words, sorted %v", len(words), slices.IsSorted(words))
	}
	for i, word := range words {
		if folded := FoldWords(word); len(folded) != 1 || folded[0] != word {
			t.Errorf("vocabulary word %q is not folded", word)
		}
		if i > 0 && words[i-1] == word {
			t.Errorf("vocabulary word %q is duplicated", word)
		}
	}
	for _, name := range []string{"kovacs", "peter", "penzugy", "nagy", "szabo", "muller", "smith", "john"} {
		if vocabulary[name] {
			t.Errorf("vocabulary holds the name %q", name)
		}
	}
	if !InVocabulary("Schwarz/Weiß") || InVocabulary("") || !strings.HasPrefix(VocabularyDigest(), "sha256:") {
		t.Fatal("vocabulary gate is broken")
	}
}

func TestLabelKeyIsCreatedOnceAndPrivate(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateLabelKey(dir)
	if err != nil || len(first) != LabelKeyBytes {
		t.Fatalf("first key = %d bytes, %v", len(first), err)
	}
	second, err := LoadOrCreateLabelKey(dir)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("second load changed the key: %v", err)
	}
	path := filepath.Join(dir, LabelKeyFile)
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("key file mode = %v, %v", info.Mode(), err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	replaced, err := LoadOrCreateLabelKey(dir)
	if err != nil || len(replaced) != LabelKeyBytes || bytes.Equal(replaced, first) {
		t.Fatalf("a damaged key must be replaced, got %d bytes, %v", len(replaced), err)
	}
	if _, err := LoadOrCreateLabelKey(filepath.Join(path, "nested")); err == nil {
		t.Fatal("a data dir that is a file must fail")
	}
}

func TestMaskWithholdsLocalPathsButKeepsRealSystemDescriptions(t *testing.T) {
	for _, in := range []string{
		`Scan to C:\Users\Scans`, "Saved to D:/Scans/2026", "Log /var/log/printer.log", "spool /usr/spool/lp0 full",
		`folder "/home/kovacs/scans"`, "path=/mnt/share/scan", "/srv/scans", `Fax archive (E:\Fax)`,
	} {
		if got, ok := Mask(in); ok || got != Withheld {
			t.Errorf("Mask(%q) = %q, %v; want a path withheld", in, got, ok)
		}
	}
	descriptions := map[string]string{
		"Canon iR-ADV C3826 /P": "Canon iR-ADV C3826 /P",
		"RICOH IM C3000 1.07 / RICOH Network Printer C model / RICOH Network Scanner C model":      "RICOH IM C3000 1.07 / RICOH Network Printer C model / RICOH Network Scanner C model",
		"Samsung M332x 382x 402x Series; V3.00.01.09     Aug-13-2020;Engine V1.00.06;NIC V6.01.00": "Samsung M332x 382x 402x Series; V3.00.01.09     Aug-13-2020;Engine V1.00.06;NIC V6.01.00",
		"Xerox VersaLink C405 MultiFunction Printer; System Software 60.70.33":                     "Xerox VersaLink C405 MultiFunction Printer; System Software 60.70.33",
		"Brother NC-8800w, Firmware Ver.Q":                                                         "Brother NC-8800w, Firmware Ver.Q",
		"Honeywell PX4ie;FW 10.2":                                                                  "Honeywell PX4ie;FW 10.2",
		"KYOCERA Document Solutions Printing System":                                               "KYOCERA Document Solutions Printing System",
		"HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012":                "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM #",
		"Lexmark CX622ade":       "Lexmark #",
		"TOSHIBA e-STUDIO2525AC": "TOSHIBA #",
		"Toner K/C/M/Y 6/26":     "Toner K/C/M/Y 6/26",
	}
	for in, want := range descriptions {
		if got, ok := Mask(in); !ok || got != want {
			t.Errorf("Mask(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, date := range []string{"06/26/2020", "6/26/20", "26/06"} {
		if LinkShaped("Built " + date) {
			t.Errorf("the path rule must not read the date %q as a path", date)
		}
	}
}
