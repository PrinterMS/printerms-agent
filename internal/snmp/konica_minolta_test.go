package snmp

import (
	"testing"
)

func kmCell(colorType, function string, value int64) PDU {
	return IntPDU(kmFunctionCounterCol+"."+colorType+"."+function, value)
}

func kmScalars(cells ...PDU) map[string]PDU {
	scalars := make(map[string]PDU, len(cells))
	for _, cell := range cells {
		scalars[cell.OID] = cell
	}
	return scalars
}

// ADR-0111
func TestCollectKonicaMinoltaCountersSumsEveryColorMode(t *testing.T) {
	scalars := kmScalars(
		kmCell("1", "1", 100), kmCell("1", "2", 900),
		kmCell("2", "1", 10), kmCell("2", "2", 90),
		kmCell("3", "1", 3), kmCell("3", "2", 4),
		kmCell("4", "1", 5), kmCell("4", "2", 6),
	)
	scalars[kmRoot+".1.5.1.1"] = IntPDU(kmRoot+".1.5.1.1", 999999)
	vc := collectKonicaMinoltaCounters(&fakeSession{scalars: scalars})
	wantInt(t, vc.Mono, 1000, "km black copy+print")
	wantInt(t, vc.Color, 118, "km full+single+two color")
}

func c200Scalars(faxBox int64) map[string]PDU {
	scalars := kmScalars(
		kmCell("1", "1", 23785), kmCell("1", "2", 63994),
		kmCell("2", "1", 1645), kmCell("2", "2", 8483),
		kmCell("3", "1", 0), kmCell("3", "2", -1),
		kmCell("4", "1", 0), kmCell("4", "2", 5),
	)
	scalars[kmRoot+".1.1.0"] = IntPDU(kmRoot+".1.1.0", 105641)
	scalars[kmRoot+".1.5.0"] = IntPDU(kmRoot+".1.5.0", 13437)
	scalars[kmFaxBoxPrintCell] = IntPDU(kmFaxBoxPrintCell, faxBox)
	return scalars
}

// ADR-0111
func TestKonicaMinoltaC200SplitAddsUpToTheTotal(t *testing.T) {
	vc := collectKonicaMinoltaCounters(&fakeSession{scalars: c200Scalars(7729)})
	wantInt(t, vc.Color, 10133, "km C200 color without the -1 cell")
	wantInt(t, vc.Mono, 95508, "km C200 black with the fax/box prints")
	wantInt(t, vc.Total, 105641, "km C200 total")
	if *vc.Mono+*vc.Color != *vc.Total {
		t.Fatalf("split %d + %d must equal the total %d", *vc.Mono, *vc.Color, *vc.Total)
	}
}

// ADR-0111
func TestKonicaMinoltaFaxBoxPrintsNeverPushPastTheTotal(t *testing.T) {
	scalars := c200Scalars(7729)
	scalars[kmRoot+".1.1.0"] = IntPDU(kmRoot+".1.1.0", 97912+5)
	vc := collectKonicaMinoltaCounters(&fakeSession{scalars: scalars})
	wantInt(t, vc.Mono, 87779, "km black as read")

	zero := collectKonicaMinoltaCounters(&fakeSession{scalars: c200Scalars(0)})
	wantInt(t, zero.Mono, 87779, "km black without fax/box prints")
}

// ADR-0111
func TestKonicaMinoltaCounterColorMode(t *testing.T) {
	tests := []struct {
		name  string
		cells []PDU
		want  DeviceColorMode
	}{
		{"color pages prove color", []PDU{kmCell("1", "2", 50), kmCell("2", "2", 7)}, DeviceColorModeColorCertified},
		{"two-color pages prove color", []PDU{kmCell("1", "2", 50), kmCell("4", "1", 1)}, DeviceColorModeColorCertified},
		{"black cells without color cells prove mono (364e)", []PDU{kmCell("1", "1", 5), kmCell("1", "2", 50)}, DeviceColorModeMonochromeCertified},
		{"zero color cells prove nothing (4050)", []PDU{kmCell("1", "2", 50), kmCell("2", "2", 0)}, DeviceColorModeUnknown},
		{"unsupported color cells prove nothing", []PDU{kmCell("1", "2", 50), kmCell("3", "2", -1)}, DeviceColorModeUnknown},
		{"missing table proves nothing", nil, DeviceColorModeUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := kmCounterColorMode(&fakeSession{scalars: kmScalars(test.cells...)}); got != test.want {
				t.Fatalf("kmCounterColorMode() = %v, want %v", got, test.want)
			}
		})
	}
}

func markerColumns(processColors int64) map[string][]PDU {
	return map[string][]PDU{
		OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", processColors)},
		OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.1", 0)},
	}
}

func tonerRow(idx, name string, level int64) []PDU {
	return []PDU{
		StrPDU(supplyOID("6", idx), name), IntPDU(supplyOID("5", idx), 3),
		IntPDU(supplyOID("9", idx), level), IntPDU(supplyOID("8", idx), 100), IntPDU(supplyOID("7", idx), 19),
	}
}

func supplyWalk(rows ...[]PDU) []PDU {
	var out []PDU
	for _, row := range rows {
		out = append(out, row...)
	}
	return out
}

func tonerColors(supplies []Supply) []string {
	var colors []string
	for _, supply := range supplies {
		if supply.Class == "toner" {
			colors = append(colors, supply.Color)
		}
	}
	return colors
}

// ADR-0111
func TestKonicaMinoltaMonoWithColorMarkerReturnsBlack(t *testing.T) {
	walks := markerColumns(4)
	walks[prtMarkerSuppliesEntry] = supplyWalk(tonerRow("1.1", "Toner (Black)", 55))
	session := &fakeSession{
		scalars: kmScalars(kmCell("1", "1", 5), kmCell("1", "2", 50)),
		walks:   walks,
	}

	supplies, _, err := suppliesWithStrategy(session, "Konica Minolta", "builtin:auto")

	if err != nil || len(supplies) != 1 || supplies[0].Color != "Black" || supplies[0].Pct == nil || *supplies[0].Pct != 55 {
		t.Fatalf("mono bizhub = %+v, %v", supplies, err)
	}
}

// ADR-0111
func TestKonicaMinoltaMonoDropsGhostColorToners(t *testing.T) {
	walks := markerColumns(1)
	walks[prtMarkerSuppliesEntry] = supplyWalk(
		tonerRow("1.1", "Toner (Cyan)", 0), tonerRow("1.2", "Toner (Magenta)", 0),
		tonerRow("1.3", "Toner (Yellow)", 0), tonerRow("1.4", "Toner (Black)", 62),
		[]PDU{StrPDU(supplyOID("6", "1.5"), "Waste Toner Box"), IntPDU(supplyOID("5", "1.5"), 4), IntPDU(supplyOID("9", "1.5"), -3)},
	)
	session := &fakeSession{
		scalars: kmScalars(kmCell("1", "1", 5), kmCell("1", "2", 50)),
		walks:   walks,
	}

	supplies, _, err := suppliesWithStrategy(session, "Konica Minolta", "builtin:auto")

	if err != nil || len(supplies) != 2 {
		t.Fatalf("mono bizhub with ghost rows = %+v, %v", supplies, err)
	}
	if colors := tonerColors(supplies); len(colors) != 1 || colors[0] != "Black" {
		t.Fatalf("toner colors = %v, want only Black", colors)
	}
}

// ADR-0111
func TestKonicaMinoltaColorReturnsAllFourToners(t *testing.T) {
	walks := markerColumns(1)
	walks[prtMarkerSuppliesEntry] = supplyWalk(
		tonerRow("1.1", "Toner (Cyan)", 76), tonerRow("1.2", "Toner (Magenta)", 78),
		tonerRow("1.3", "Toner (Yellow)", 77), tonerRow("1.4", "Toner (Black)", 86),
	)
	session := &fakeSession{
		scalars: kmScalars(kmCell("1", "2", 22876), kmCell("2", "2", 6711)),
		walks:   walks,
	}

	supplies, _, err := suppliesWithStrategy(session, "Konica Minolta", "builtin:auto")

	if err != nil || len(tonerColors(supplies)) != 4 {
		t.Fatalf("color bizhub = %+v, %v", supplies, err)
	}
}

// ADR-0111
func TestKonicaMinoltaColorWithBlackOnlyTableIsRejected(t *testing.T) {
	walks := markerColumns(4)
	walks[prtMarkerSuppliesEntry] = supplyWalk(tonerRow("1.1", "Toner (Black)", 86))
	session := &fakeSession{
		scalars: kmScalars(kmCell("1", "2", 100), kmCell("2", "2", 10)),
		walks:   walks,
	}

	if supplies, _, err := suppliesWithStrategy(session, "Konica Minolta", "builtin:auto"); err == nil {
		t.Fatalf("color bizhub black-only table accepted: %+v", supplies)
	}
}
