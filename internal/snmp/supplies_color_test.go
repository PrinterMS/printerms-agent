// ADR-0118
package snmp

import (
	"errors"
	"strings"
	"testing"
)

func monoMarkerWalks(supplyRows ...PDU) map[string][]PDU {
	return map[string][]PDU{
		OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", 1)},
		OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.1", 0)},
		prtMarkerSuppliesEntry:    supplyRows,
	}
}

func TestCollectSuppliesLabelsSoleColorlessTonerOnLiveMonochrome(t *testing.T) {
	session := &fakeSession{walks: monoMarkerWalks(
		StrPDU(supplyOID("6", "1.1"), "Toner"),
		IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 40),
		IntPDU(supplyOID("8", "1.1"), 100), IntPDU(supplyOID("7", "1.1"), 19),
		StrPDU(supplyOID("6", "1.2"), "Waste Toner Box"),
		IntPDU(supplyOID("5", "1.2"), 4), IntPDU(supplyOID("9", "1.2"), -3),
	)}

	supplies, source, err := suppliesWithStrategy(session, "Konica Minolta", "builtin:auto")

	if err != nil || source != SupplySourceStandard || len(supplies) != 2 {
		t.Fatalf("mono colorless toner snapshot = %+v, %v, %v", supplies, source, err)
	}
	if supplies[0].Class != "toner" || supplies[0].Color != "Black" || supplies[0].Pct == nil || *supplies[0].Pct != 40 {
		t.Fatalf("sole toner = %+v, want black 40%%", supplies[0])
	}
}

func TestCollectSuppliesReportsTonerColorContradiction(t *testing.T) {
	session := &fakeSession{walks: monoMarkerWalks(
		StrPDU(supplyOID("6", "1.1"), "Toner"), IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 40),
		StrPDU(supplyOID("6", "1.2"), "Toner"), IntPDU(supplyOID("5", "1.2"), 3), IntPDU(supplyOID("9", "1.2"), 50),
	)}

	supplies, _, err := suppliesWithStrategy(session, "Konica Minolta", "builtin:auto")

	if !errors.Is(err, ErrTonerColorContradiction) || len(supplies) != 0 {
		t.Fatalf("ambiguous mono snapshot = %+v, %v", supplies, err)
	}
	if !strings.Contains(err.Error(), `"Toner (1.1)"=""`) {
		t.Fatalf("contradiction error lacks the toner rows: %v", err)
	}
}

func TestLabelSoleMonochromeTonerLeavesOtherShapesAlone(t *testing.T) {
	colored := []Supply{{Class: "toner", Color: "Cyan"}}
	if got := labelSoleMonochromeToner(colored); got[0].Color != "Cyan" {
		t.Fatalf("colored toner relabelled: %+v", got)
	}
	two := []Supply{{Class: "toner"}, {Class: "toner"}}
	if got := labelSoleMonochromeToner(two); got[0].Color != "" || got[1].Color != "" {
		t.Fatalf("multi-toner snapshot relabelled: %+v", got)
	}
	original := []Supply{{Class: "toner"}, {Class: "waste"}}
	labeled := labelSoleMonochromeToner(original)
	if labeled[0].Color != "Black" || original[0].Color != "" {
		t.Fatalf("labelling must copy: labeled=%+v original=%+v", labeled, original)
	}
	if describeTonerRows(nil) != "no toner rows" {
		t.Fatal("empty description")
	}
}

func colorantRows(values ...string) []PDU {
	rows := make([]PDU, 0, len(values))
	for i, value := range values {
		rows = append(rows, StrPDU(OIDPrtMarkerColorantVal+".1."+string(rune('1'+i)), value))
	}
	return rows
}

func TestCollectSuppliesReadsSamsungEngineMonoTonerDespiteSpotColorant(t *testing.T) {
	session := &fakeSession{walks: map[string][]PDU{
		OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", 1)},
		OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.1", 1)},
		OIDPrtMarkerColorantVal:   colorantRows("Black"),
		prtMarkerSuppliesEntry: {
			StrPDU(supplyOID("6", "1.1"), "Black Toner S/N :CRUM-17080153093"),
			IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 630),
			IntPDU(supplyOID("8", "1.1"), 3000), IntPDU(supplyOID("7", "1.1"), 13),
		},
	}}

	supplies, _, err := suppliesWithStrategy(session, "Samsung", "builtin:auto")

	if err != nil || len(supplies) != 1 || supplies[0].Color != "Black" || supplies[0].Pct == nil || *supplies[0].Pct != 21 {
		t.Fatalf("Samsung-engine mono snapshot = %+v, %v; want black 21%%", supplies, err)
	}
}

func TestCollectSuppliesKeepsInksWhenColorantsContradictMonoMarker(t *testing.T) {
	inks := []string{"black ink", "cyan ink", "magenta ink", "yellow ink"}
	rows := []PDU{}
	for i, ink := range inks {
		index := "1." + string(rune('1'+i))
		rows = append(rows,
			StrPDU(supplyOID("6", index), ink+" HP F9J68A"), IntPDU(supplyOID("5", index), 3),
			IntPDU(supplyOID("9", index), 1500), IntPDU(supplyOID("8", index), 3000), IntPDU(supplyOID("7", index), 15),
		)
	}
	walks := monoMarkerWalks(rows...)
	walks[OIDPrtMarkerColorantVal] = colorantRows(inks...)

	supplies, _, err := suppliesWithStrategy(&fakeSession{walks: walks}, "HP", "builtin:auto")

	if err != nil || len(supplies) != 4 {
		t.Fatalf("DesignJet ink snapshot = %+v, %v; want four inks", supplies, err)
	}
}

func TestColorantTableColorMode(t *testing.T) {
	cases := []struct {
		values []string
		want   DeviceColorMode
	}{
		{nil, DeviceColorModeUnknown},
		{[]string{"Black"}, DeviceColorModeMonochromeCertified},
		{[]string{"black", "cyan", "magenta", "yellow"}, DeviceColorModeColorCertified},
		{[]string{"unknown"}, DeviceColorModeUnknown},
		{[]string{"black", "black"}, DeviceColorModeUnknown},
		{[]string{"black", "red"}, DeviceColorModeUnknown},
		{[]string{"black", "other"}, DeviceColorModeMonochromeCertified},
		{[]string{"black", "other", "cyan", "magenta", "yellow"}, DeviceColorModeColorCertified},
	}
	for _, tc := range cases {
		session := &fakeSession{walks: map[string][]PDU{OIDPrtMarkerColorantVal: colorantRows(tc.values...)}}
		if got := colorantTableColorMode(session); got != tc.want {
			t.Errorf("colorantTableColorMode(%v) = %v, want %v", tc.values, got, tc.want)
		}
	}
}

func TestCollectDeviceColorModeKeepsAgreeingEvidence(t *testing.T) {
	walks := monoMarkerWalks()
	walks[OIDPrtMarkerColorantVal] = colorantRows("Black")
	if got := collectDeviceColorMode(&fakeSession{walks: walks}); got != DeviceColorModeMonochromeCertified {
		t.Fatalf("agreeing mono evidence = %v", got)
	}
	if got := collectDeviceColorMode(&fakeSession{walks: monoMarkerWalks()}); got != DeviceColorModeMonochromeCertified {
		t.Fatalf("marker-only mono evidence = %v", got)
	}
}

func TestProvenMonochromeEngine(t *testing.T) {
	ricoh := monoMarkerWalks()
	ricoh[OIDPrtMarkerColorantVal] = colorantRows("black", "other")
	if !ProvenMonochromeEngine(&fakeSession{walks: ricoh}) {
		t.Fatal("Ricoh mono engine not proven monochrome")
	}
	samsung := map[string][]PDU{
		OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", 1)},
		OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.1", 1)},
		OIDPrtMarkerColorantVal:   colorantRows("Black"),
	}
	if ProvenMonochromeEngine(&fakeSession{walks: samsung}) || ProvenMonochromeEngine(&fakeSession{}) {
		t.Fatal("contradicting or missing marker evidence proved monochrome")
	}
}
