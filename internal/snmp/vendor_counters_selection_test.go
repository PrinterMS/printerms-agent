package snmp

import (
	"fmt"
	"strings"
	"testing"
)

const selectionRepeats = 500

type tableRow struct {
	index string
	key   any
	value int64
}

const unreadable int64 = -1

func counterTable(keyCol, valCol string, rows ...tableRow) map[string][]PDU {
	walks := map[string][]PDU{}
	for _, r := range rows {
		keyOID, valOID := keyCol+"."+r.index, valCol+"."+r.index
		switch key := r.key.(type) {
		case int:
			walks[keyCol] = append(walks[keyCol], IntPDU(keyOID, int64(key)))
		case string:
			walks[keyCol] = append(walks[keyCol], StrPDU(keyOID, key))
		}
		value := IntPDU(valOID, r.value)
		if r.value == unreadable {
			value = StrPDU(valOID, "n/a")
		}
		walks[valCol] = append(walks[valCol], value)
	}
	return walks
}

func xeroxTable(rows ...tableRow) map[string][]PDU {
	return counterTable(xeroxLabelCol, xeroxValueCol, rows...)
}

func ricohTable(rows ...tableRow) map[string][]PDU {
	return counterTable(ricohRoot+".2.19.5.1.2", ricohRoot+".2.19.5.1.9", rows...)
}

func lexmarkTable(rows ...tableRow) map[string][]PDU {
	return counterTable(lexmarkTypeCol, lexmarkValueCol, rows...)
}

func sharpTable(rows ...tableRow) map[string][]PDU {
	return counterTable(sharpNameCol, sharpValueCol, rows...)
}

func describeCounters(v VendorCounters) string {
	var parts []string
	for _, f := range []struct {
		name  string
		value *int64
	}{{"mono", v.Mono}, {"color", v.Color}, {"total", v.Total}, {"scan", v.Scan}} {
		if f.value != nil {
			parts = append(parts, fmt.Sprintf("%s=%d", f.name, *f.value))
		}
	}
	for _, f := range []struct {
		name string
		set  bool
	}{{"split-withheld", v.SplitWithheld}, {"color-withheld", v.ColorWithheld}, {"total-withheld", v.TotalWithheld}} {
		if f.set {
			parts = append(parts, f.name)
		}
	}
	return strings.Join(parts, " ")
}

// ADR-0111
func TestVendorCounterSelection(t *testing.T) {
	xeroxMono, xeroxColor, xeroxTotal := xeroxValueCol+".1.20.34", xeroxValueCol+".1.20.33", xeroxValueCol+".1.20.1"

	tests := []struct {
		name    string
		vendor  string
		walks   map[string][]PDU
		scalars map[string]PDU
		want    string
	}{
		{name: "xerox exact black beside its subsets", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.7", "Black Impressions", 9000}, tableRow{"8.20.8", "Black Copied Impressions", 2500},
			tableRow{"8.20.9", "Black Printed Impressions", 6500}, tableRow{"8.20.10", "Black Large Impressions", 300},
			tableRow{"8.20.11", "Black + Color Level 1 Impressions", 9100},
		), want: "mono=9000"},
		{name: "xerox exact color beside its subsets", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.7", "Color Impressions", 4000}, tableRow{"8.20.8", "Color Copied Impressions", 700},
		), want: "color=4000"},
		{name: "xerox exact total beside its subsets", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.1", "Total Impressions", 13000}, tableRow{"8.20.2", "Total Large Impressions", 300},
		), want: "total=13000"},
		{name: "xerox exact name smaller than the substring match", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.7", "Black Impressions", 100}, tableRow{"8.20.8", "Black + Color Level 1 Impressions", 900},
		), want: "mono=100"},
		{name: "xerox C-code prefix, padding and British spelling", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.1", "C2 -  BLACK  Impressions \x00", 9000}, tableRow{"8.20.2", "C5 - Black Large Impressions", 300},
			tableRow{"8.20.3", "Colour Impressions", 4000}, tableRow{"8.20.4", "Colour Large Impressions", 20},
		), want: "mono=9000 color=4000"},
		{name: "xerox a prefix that is not a C-code is not exact", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.1", "Copy - Black Impressions", 2500}, tableRow{"8.20.2", "Print - Black Impressions", 6500},
		), want: "split-withheld"},
		{name: "xerox lifetime row before its resettable twin", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.30.7", "Black Impressions", 40}, tableRow{"8.20.7", "Black Impressions", 9000},
		), want: "mono=9000"},
		{name: "xerox only a resettable exact row still beats subsets", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.30.7", "Black Impressions", 40}, tableRow{"8.20.8", "Black Copied Impressions", 2500},
		), want: "mono=40"},
		{name: "xerox differing exact rows", vendor: "Xerox", walks: xeroxTable(
			tableRow{"1.20.7", "Black Impressions", 9000}, tableRow{"8.20.7", "Black Impressions", 8000},
		), want: "split-withheld"},
		{name: "xerox equal exact rows", vendor: "Xerox", walks: xeroxTable(
			tableRow{"1.20.7", "Black Impressions", 9000}, tableRow{"8.20.7", "Black Impressions", 9000},
		), want: "mono=9000"},
		{name: "xerox differing subsets without an exact row", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.8", "Black Copied Impressions", 2500}, tableRow{"8.20.9", "Black Printed Impressions", 6500},
		), want: "split-withheld"},
		{name: "xerox single match without an exact row", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.8", "Total Black Impressions", 9000},
		), want: "mono=9000"},
		{name: "xerox equal matches without an exact row", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.8", "Black Printed Impressions", 9000}, tableRow{"8.20.9", "Total Black Impressions", 9000},
		), want: "mono=9000"},
		{name: "xerox unreadable exact row never hands over to a subset", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.7", "Black Impressions", unreadable}, tableRow{"8.20.8", "Black Copied Impressions", 2500},
		), want: "split-withheld"},
		{name: "xerox unreadable exact row alone is absent", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.7", "Black Impressions", unreadable},
		), want: ""},
		{name: "xerox unreadable subset is skipped", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.8", "Black Copied Impressions", unreadable}, tableRow{"8.20.9", "Black Printed Impressions", 6500},
		), want: "mono=6500"},
		{name: "xerox ambiguous color withholds mono too", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.7", "Black Impressions", 9000},
			tableRow{"8.20.8", "Color Copied Impressions", 700}, tableRow{"8.20.9", "Color Printed Impressions", 3300},
		), want: "split-withheld color-withheld"},
		{name: "xerox ambiguous mono keeps the color evidence", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.7", "Color Impressions", 4000},
			tableRow{"8.20.8", "Black Copied Impressions", 2500}, tableRow{"8.20.9", "Black Printed Impressions", 6500},
		), want: "split-withheld color-withheld"},
		{name: "xerox zero color meter beside ambiguous mono is evidence", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.7", "Color Impressions", 0},
			tableRow{"8.20.8", "Black Copied Impressions", 2500}, tableRow{"8.20.9", "Black Printed Impressions", 6500},
		), want: "split-withheld color-withheld"},
		{name: "xerox ambiguous total leaves the split", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.1", "Black Impressions", 9000},
			tableRow{"8.20.2", "Total Large Impressions", 300}, tableRow{"8.20.3", "Total Printed Impressions", 800},
		), want: "mono=9000 total-withheld"},
		{name: "xerox fixed rows win over ambiguous labels", vendor: "Xerox", walks: xeroxTable(
			tableRow{"8.20.1", "Black Copied Impressions", 2500}, tableRow{"8.20.2", "Black Printed Impressions", 6500},
			tableRow{"8.20.3", "Color Copied Impressions", 700}, tableRow{"8.20.4", "Color Printed Impressions", 3300},
			tableRow{"8.20.5", "Total Large Impressions", 300}, tableRow{"8.20.6", "Total Printed Impressions", 800},
		), scalars: map[string]PDU{
			xeroxMono: IntPDU(xeroxMono, 9000), xeroxColor: IntPDU(xeroxColor, 4000), xeroxTotal: IntPDU(xeroxTotal, 13000),
		}, want: "mono=9000 color=4000 total=13000"},

		{name: "ricoh differing 609 rows", vendor: "Ricoh", walks: ricohTable(
			tableRow{"7", 609, 320000}, tableRow{"31", 609, 1200},
		), want: "split-withheld"},
		{name: "ricoh equal 609 rows", vendor: "Ricoh", walks: ricohTable(
			tableRow{"7", 609, 320000}, tableRow{"31", 609, 320000},
		), want: "mono=320000"},
		{name: "ricoh ambiguous 609 never becomes 401+201", vendor: "Ricoh", walks: ricohTable(
			tableRow{"7", 609, 320000}, tableRow{"31", 609, 1200}, tableRow{"8", 401, 200000}, tableRow{"9", 201, 120000},
		), want: "split-withheld"},
		{name: "ricoh readable and unreadable 609", vendor: "Ricoh", walks: ricohTable(
			tableRow{"7", 609, 320000}, tableRow{"31", 609, unreadable},
		), want: "split-withheld"},
		{name: "ricoh ambiguous 608 never becomes 403+203", vendor: "Ricoh", walks: ricohTable(
			tableRow{"1", 609, 10}, tableRow{"2", 608, 5}, tableRow{"3", 608, 6}, tableRow{"4", 403, 4}, tableRow{"5", 203, 1},
		), want: "split-withheld color-withheld"},
		{name: "ricoh ambiguous part spoils the sum", vendor: "Ricoh", walks: ricohTable(
			tableRow{"1", 821, 10}, tableRow{"2", 821, 12}, tableRow{"3", 811, 7},
		), want: "split-withheld"},
		{name: "ricoh duplicate part is irrelevant beside 609", vendor: "Ricoh", walks: ricohTable(
			tableRow{"1", 609, 30}, tableRow{"2", 401, 10}, tableRow{"3", 401, 12},
		), want: "mono=30"},
		{name: "ricoh ambiguous scan withholds scan only", vendor: "Ricoh", walks: ricohTable(
			tableRow{"1", 609, 30}, tableRow{"2", 874, 4}, tableRow{"3", 874, 5}, tableRow{"4", 873, 2},
		), want: "mono=30"},

		{name: "lexmark differing type 3 rows", vendor: "Lexmark", walks: lexmarkTable(
			tableRow{"1.1", 3, 48000}, tableRow{"1.2", 3, 31000},
		), want: "split-withheld"},
		{name: "lexmark ambiguous 3 never becomes 17+33+49", vendor: "Lexmark", walks: lexmarkTable(
			tableRow{"1.1", 3, 48000}, tableRow{"1.2", 3, 31000}, tableRow{"1.3", 17, 40000}, tableRow{"1.4", 33, 8000},
		), want: "split-withheld"},
		{name: "lexmark ambiguous 4 never becomes 18+34+50", vendor: "Lexmark", walks: lexmarkTable(
			tableRow{"1.1", 3, 100}, tableRow{"1.2", 4, 7}, tableRow{"1.3", 4, 9}, tableRow{"1.4", 18, 7},
		), want: "split-withheld color-withheld"},
		{name: "lexmark ambiguous part spoils the sum", vendor: "Lexmark", walks: lexmarkTable(
			tableRow{"1.1", 17, 10}, tableRow{"1.2", 49, 1}, tableRow{"1.3", 49, 2},
		), want: "split-withheld"},
		{name: "lexmark ambiguous total leaves the split", vendor: "Lexmark", walks: lexmarkTable(
			tableRow{"1.1", 2, 900}, tableRow{"1.2", 2, 500}, tableRow{"1.3", 3, 700},
		), want: "mono=700 total-withheld"},
		{name: "lexmark equal rows", vendor: "Lexmark", walks: lexmarkTable(
			tableRow{"1.1", 2, 900}, tableRow{"1.2", 2, 900}, tableRow{"1.3", 3, 900}, tableRow{"1.4", 3, 900},
		), want: "mono=900 total=900"},

		{name: "sharp exact name wins", vendor: "Sharp", walks: sharpTable(
			tableRow{"7.4.50", "Scan to E-mail/FTP", 3200}, tableRow{"8.4.50", "Scan to E-mail", 900},
		), want: "scan=3200"},
		{name: "sharp differing exact rows", vendor: "Sharp", walks: sharpTable(
			tableRow{"7.4.50", "Scan to E-mail/FTP", 3200}, tableRow{"8.4.50", "Scan to E-mail/FTP", 900},
		), want: ""},
		{name: "sharp differing matches never become the per-color sum", vendor: "Sharp", walks: sharpTable(
			tableRow{"7.4.50", "Scan to E-mail", 3200}, tableRow{"8.4.50", "Scan to Mail", 900},
			tableRow{"7.4.51", "Black & White Scanner Count", 1000},
		), want: ""},
		{name: "sharp equal matches", vendor: "Sharp", walks: sharpTable(
			tableRow{"7.4.50", "Scan to E-mail", 900}, tableRow{"8.4.50", "Scan to Mail", 900},
		), want: "scan=900"},
		{name: "sharp single match without the exact name", vendor: "Sharp", walks: sharpTable(
			tableRow{"8.4.50", "Scan to Mail", 900}, tableRow{"8.4.51", "Black & White Scanner Count", 100},
		), want: "scan=900"},
		{name: "sharp unreadable exact row never hands over", vendor: "Sharp", walks: sharpTable(
			tableRow{"7.4.50", "Scan to E-mail/FTP", unreadable}, tableRow{"8.4.50", "Scan to E-mail", 900},
		), want: ""},
		{name: "sharp unreadable total alone uses the per-color sum", vendor: "Sharp", walks: sharpTable(
			tableRow{"7.4.50", "Scan to E-mail/FTP", unreadable},
			tableRow{"7.4.51", "Black & White Scanner Count", 100}, tableRow{"7.4.53", "Full Color Scanner Count", 40},
		), want: "scan=140"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := &fakeSession{walks: tt.walks, scalars: tt.scalars}
			seen := map[string]int{}

			for range selectionRepeats {
				counters, _ := CollectVendorCounters(session, tt.vendor)
				seen[describeCounters(counters)]++
			}

			if seen[tt.want] != selectionRepeats {
				t.Errorf("selected %v, want %q in all %d reads", seen, tt.want, selectionRepeats)
			}
		})
	}
}

// ADR-0111
func TestCounterSelectionRevisionCoversOnlyChangedPacks(t *testing.T) {
	tests := []struct {
		manufacturer, strategy string
		want                   int
	}{
		{"Xerox", "builtin:auto", counterSelectionRevision},
		{"Ricoh", "", 3},
		{"Lexmark", "builtin:auto", counterSelectionRevision},
		{"Sharp", "builtin:auto", counterSelectionRevision},
		{"Dell", "builtin:lexmark", counterSelectionRevision},
		{"Xerox", "builtin:standard", 0},
		{"Xerox", "remote:scalar-counters-v1", 0},
		{"HP", "builtin:auto", 0},
		{"Canon", "builtin:auto", 1},
		{"Konica Minolta", "builtin:auto", 1},
		{"Brother", "builtin:auto", 1},
		{"Kyocera", "builtin:auto", 0},
		{"OKI", "builtin:auto", 0},
		{"Pantum", "builtin:auto", 0},
		{"", "builtin:auto", 0},
	}
	for _, tt := range tests {
		if got := CounterSelectionRevision(tt.manufacturer, tt.strategy); got != tt.want {
			t.Errorf("CounterSelectionRevision(%q, %q) = %d, want %d", tt.manufacturer, tt.strategy, got, tt.want)
		}
	}
}
