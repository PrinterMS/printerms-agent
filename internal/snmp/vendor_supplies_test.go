package snmp

import (
	"fmt"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

func wantPct(t *testing.T, s Supply, color string, pct int16) {
	t.Helper()
	if s.Color != color {
		t.Errorf("color = %q, want %q (%+v)", s.Color, color, s)
	}
	if s.Pct == nil || *s.Pct != pct {
		t.Errorf("%s pct = %v, want %d", color, s.Pct, pct)
	}
}

func TestCollectRicohSupplies(t *testing.T) {
	levelCol := ricohTonerRoot + ".5"
	nameCol := ricohTonerRoot + ".2"
	sess := &fakeSession{walks: map[string][]PDU{
		levelCol: {
			IntPDU(levelCol+".1", 80), IntPDU(levelCol+".2", 50),
			IntPDU(levelCol+".3", 30), IntPDU(levelCol+".4", 10),
		},
		nameCol: {
			StrPDU(nameCol+".1", "Black Toner"), StrPDU(nameCol+".2", "Cyan Toner"),
			StrPDU(nameCol+".3", "Magenta Toner"), StrPDU(nameCol+".4", "Yellow Toner"),
		},
	}}
	got := collectRicohSupplies(sess)
	if len(got) != 4 {
		t.Fatalf("ricoh supplies = %d, want 4", len(got))
	}
	wantPct(t, got[0], "Black", 80)
	wantPct(t, got[1], "Cyan", 50)
	wantPct(t, got[3], "Yellow", 10)
}

func TestCollectRicohSuppliesColorByIndex(t *testing.T) {
	levelCol := ricohTonerRoot + ".5"
	nameCol := ricohTonerRoot + ".2"
	sess := &fakeSession{walks: map[string][]PDU{
		levelCol: {IntPDU(levelCol+".3", 42)},
		nameCol:  {StrPDU(nameCol+".3", "Toner")},
	}}
	got := collectRicohSupplies(sess)
	if len(got) != 1 || got[0].Color != "Magenta" {
		t.Fatalf("slot-index color fallback failed: %+v", got)
	}
}

func TestVendorPercentageSentinelIsNotReportedAsFull(t *testing.T) {
	levelCol := ricohTonerRoot + ".5"
	nameCol := ricohTonerRoot + ".2"
	sess := &fakeSession{walks: map[string][]PDU{
		levelCol: {IntPDU(levelCol+".1", 255)},
		nameCol:  {StrPDU(nameCol+".1", "Black Toner")},
	}}
	got := collectRicohSupplies(sess)
	if len(got) != 1 {
		t.Fatalf("ricoh supplies = %d, want 1", len(got))
	}
	if got[0].Pct != nil || got[0].Status != "unknown" {
		t.Fatalf("out-of-range direct percentage became a valid level: %+v", got[0])
	}
}

func TestCollectBrotherSupplies(t *testing.T) {
	blob := concat(
		brotherRec(0x81, 90), brotherRec(0x82, 60), brotherRec(0x83, 40), brotherRec(0x84, 20),
		brotherRec(0x41, 7500),
		brotherRec(0x6A, 8800),
		[]byte{0xFF, 0xFF, 0xFF, 0xFF},
	)
	sess := &fakeSession{scalars: map[string]PDU{brInfoMaintenance: BytesPDU(brInfoMaintenance, blob)}}
	got := collectBrotherSupplies(sess)
	if len(got) != 6 {
		t.Fatalf("brother supplies = %d, want 6: %+v", len(got), got)
	}
	wantPct(t, got[0], "Black", 90)
	wantPct(t, got[3], "Yellow", 20)
	if got[4].Class != "drum" || got[4].Pct == nil || *got[4].Pct != 75 {
		t.Errorf("drum (0.01%%) wrong: %+v", got[4])
	}
}

func TestCollectOKISupplies(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		okiTonerCol:     {StrPDU(okiTonerCol+".1", "69")},
		okiTonerNameCol: {StrPDU(okiTonerNameCol+".1", "BLACK")},
	}}
	got := collectOKISupplies(sess)
	if len(got) != 1 {
		t.Fatalf("oki supplies = %+v, want 1", got)
	}
	wantPct(t, got[0], "Black", 69)

	color := collectOKISupplies(&fakeSession{walks: map[string][]PDU{
		okiTonerCol: {
			StrPDU(okiTonerCol+".1", "55"), IntPDU(okiTonerCol+".2", 33),
			StrPDU(okiTonerCol+".3", "12"), StrPDU(okiTonerCol+".4", "80"),
		},
		okiTonerNameCol: {
			StrPDU(okiTonerNameCol+".1", "CYAN"), StrPDU(okiTonerNameCol+".2", "MAGENTA"),
			StrPDU(okiTonerNameCol+".3", "YELLOW"), StrPDU(okiTonerNameCol+".4", "WHITE"),
		},
	}})
	if len(color) != 3 {
		t.Fatalf("oki colour supplies = %+v, want 3", color)
	}
	wantPct(t, color[0], "Cyan", 55)
	wantPct(t, color[1], "Magenta", 33)
	wantPct(t, color[2], "Yellow", 12)
}

func TestCollectPantumSupplies(t *testing.T) {
	sess := &fakeSession{scalars: map[string]PDU{
		pantumTonerOID: IntPDU(pantumTonerOID, 65),
		pantumDrumOID:  IntPDU(pantumDrumOID, 88),
	}}
	got := collectPantumSupplies(sess)
	if len(got) != 2 {
		t.Fatalf("pantum supplies = %d, want 2", len(got))
	}
	wantPct(t, got[0], "Black", 65)
	if got[1].Class != "drum" || got[1].Pct == nil || *got[1].Pct != 88 {
		t.Errorf("pantum drum wrong: %+v", got[1])
	}
}

func TestCollectSuppliesForDispatch(t *testing.T) {
	levelCol := ricohTonerRoot + ".5"
	nameCol := ricohTonerRoot + ".2"
	ricoh := &fakeSession{walks: map[string][]PDU{
		levelCol: {
			IntPDU(levelCol+".1", 77), IntPDU(levelCol+".2", 66),
			IntPDU(levelCol+".3", 55), IntPDU(levelCol+".4", 44),
		},
		nameCol: {
			StrPDU(nameCol+".1", "Black"), StrPDU(nameCol+".2", "Cyan"),
			StrPDU(nameCol+".3", "Magenta"), StrPDU(nameCol+".4", "Yellow"),
		},
	}}
	got, err := CollectSuppliesFor(ricoh, "Ricoh")
	if err != nil || len(got) != 4 || got[0].Pct == nil || *got[0].Pct != 77 {
		t.Fatalf("ricoh private path not taken: %+v (%v)", got, err)
	}

	hp := &fakeSession{walks: map[string][]PDU{
		prtMarkerSuppliesEntry: {
			StrPDU(supplyOID("6", "1.1"), "Black Cartridge"),
			IntPDU(supplyOID("5", "1.1"), 3),
			IntPDU(supplyOID("9", "1.1"), 45),
			IntPDU(supplyOID("8", "1.1"), 100),
		},
	}}
	std, err := CollectSuppliesFor(hp, "HP")
	if err != nil || len(std) != 1 || std[0].Color != "Black" {
		t.Fatalf("hp standard path wrong: %+v (%v)", std, err)
	}
}

func TestCollectSuppliesWithSourceReportsWinningPath(t *testing.T) {
	levelCol := ricohTonerRoot + ".5"
	nameCol := ricohTonerRoot + ".2"
	vendor := &fakeSession{walks: map[string][]PDU{
		levelCol: {
			IntPDU(levelCol+".1", 77), IntPDU(levelCol+".2", 66),
			IntPDU(levelCol+".3", 55), IntPDU(levelCol+".4", 44),
		},
		nameCol: {
			StrPDU(nameCol+".1", "Black Toner"), StrPDU(nameCol+".2", "Cyan Toner"),
			StrPDU(nameCol+".3", "Magenta Toner"), StrPDU(nameCol+".4", "Yellow Toner"),
		},
	}}
	if _, source, err := suppliesWithStrategy(vendor, "Ricoh", "builtin:auto"); err != nil || source != SupplySourceVendor {
		t.Fatalf("Ricoh source = %v, err=%v; want vendor", source, err)
	}

	standard := &fakeSession{walks: map[string][]PDU{prtMarkerSuppliesEntry: {
		StrPDU(supplyOID("6", "1.1"), "Black Cartridge"),
		IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 45),
		IntPDU(supplyOID("8", "1.1"), 100),
	}}}
	if _, source, err := suppliesWithStrategy(standard, "HP", "builtin:auto"); err != nil || source != SupplySourceStandard {
		t.Fatalf("HP source = %v, err=%v; want standard", source, err)
	}
	if _, source, err := suppliesWithStrategy(standard, "Ricoh", "builtin:auto"); err != nil || source != SupplySourceStandardFallback {
		t.Fatalf("Ricoh fallback source = %v, err=%v; want standard fallback", source, err)
	}
}

func TestCollectSuppliesWithStrategySupportsVerifiedOEMRebrand(t *testing.T) {
	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	session := &fakeSession{walks: map[string][]PDU{
		levelColumn: {
			IntPDU(levelColumn+".1", 72), IntPDU(levelColumn+".2", 62),
			IntPDU(levelColumn+".3", 52), IntPDU(levelColumn+".4", 42),
		},
		nameColumn: {
			StrPDU(nameColumn+".1", "Black Toner"), StrPDU(nameColumn+".2", "Cyan Toner"),
			StrPDU(nameColumn+".3", "Magenta Toner"), StrPDU(nameColumn+".4", "Yellow Toner"),
		},
	}}

	supplies, source, err := suppliesWithStrategy(session, "OEM Printer Co", "builtin:ricoh")

	if err != nil || source != SupplySourceVendor || len(supplies) != 4 {
		t.Fatalf("suppliesWithStrategy() = %+v, %v, %v", supplies, source, err)
	}
	if supplies[0].Pct == nil || *supplies[0].Pct != 72 || supplies[0].Class != "toner" {
		t.Fatalf("remapped supply = %+v", supplies[0])
	}
}

func TestCollectSuppliesWithColorModeRequiresCertificationForPrivateBlackOnly(t *testing.T) {
	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	session := &fakeSession{walks: map[string][]PDU{
		levelColumn: {IntPDU(levelColumn+".1", 72)},
		nameColumn:  {StrPDU(nameColumn+".1", "Black Toner")},
		prtMarkerSuppliesEntry: {
			StrPDU(supplyOID("6", "1.1"), "Standard Black Cartridge"),
			IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 45),
			IntPDU(supplyOID("8", "1.1"), 100), IntPDU(supplyOID("7", "1.1"), 19),
		},
	}}

	unproven, unprovenSource, unprovenErr := CollectSuppliesWithDefinitionsAndColorMode(
		session, "Ricoh", "builtin:ricoh", nil, nil, DeviceColorModeUnknown,
	)
	certified, certifiedSource, certifiedErr := CollectSuppliesWithDefinitionsAndColorMode(
		session, "Ricoh", "builtin:ricoh", nil, nil, DeviceColorModeMonochromeCertified,
	)

	if unprovenErr != nil || unprovenSource != SupplySourceVendor || len(unproven) != 1 ||
		unproven[0].Description != "Black Toner" {
		t.Fatalf("corroborated black-only result = %+v, %v, %v", unproven, unprovenSource, unprovenErr)
	}
	if certifiedErr != nil || certifiedSource != SupplySourceVendor || len(certified) != 1 ||
		certified[0].Description != "Black Toner" {
		t.Fatalf("certified mono result = %+v, %v, %v", certified, certifiedSource, certifiedErr)
	}
}

func standardSupplyRows(suffix, description string, supplyType, level, colorant int64) []PDU {
	return []PDU{
		StrPDU(supplyOID("6", suffix), description),
		IntPDU(supplyOID("5", suffix), supplyType), IntPDU(supplyOID("9", suffix), level),
		IntPDU(supplyOID("8", suffix), 100), IntPDU(supplyOID("7", suffix), 19),
		IntPDU(supplyOID("3", suffix), colorant),
	}
}

func TestCollectSuppliesPrefersPrivateBlackOnlyOverStandardWasteBottle(t *testing.T) {
	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	standard := append(standardSupplyRows("1.1", "Toner Black", 3, 10, 1), standardSupplyRows("1.2", "Waste Toner", 4, 100, 1)...)
	session := &fakeSession{walks: map[string][]PDU{
		levelColumn:             {IntPDU(levelColumn+".1", 10)},
		nameColumn:              {StrPDU(nameColumn+".1", "Black Toner")},
		prtMarkerSuppliesEntry:  standard,
		OIDPrtMarkerColorantVal: {StrPDU(OIDPrtMarkerColorantVal+".1.1", "black")},
	}}

	supplies, source, err := suppliesWithStrategy(session, "Ricoh", "builtin:ricoh")

	if err != nil || source != SupplySourceVendor || len(supplies) != 1 || supplies[0].Description != "Black Toner" {
		t.Fatalf("mono Ricoh snapshot = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesRejectsPrivateBlackOnlyWhenStandardListsColorToners(t *testing.T) {
	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	standard := []PDU{}
	for i, color := range []string{"Black", "Cyan", "Magenta", "Yellow"} {
		standard = append(standard, standardSupplyRows(fmt.Sprintf("1.%d", i+1), color+" Toner", 3, 50, 0)...)
	}
	session := &fakeSession{walks: map[string][]PDU{
		levelColumn:            {IntPDU(levelColumn+".1", 72)},
		nameColumn:             {StrPDU(nameColumn+".1", "Black Toner")},
		prtMarkerSuppliesEntry: standard,
	}}

	supplies, source, err := suppliesWithStrategy(session, "Ricoh", "builtin:ricoh")

	if err != nil || source != SupplySourceStandardFallback || len(supplies) != 4 {
		t.Fatalf("black-only private snapshot on a color printer = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesKeepsRicohNearEndCartridgeInPrivateSnapshot(t *testing.T) {
	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	session := &fakeSession{walks: map[string][]PDU{
		levelColumn: {
			IntPDU(levelColumn+".1", 20), IntPDU(levelColumn+".2", -3),
			IntPDU(levelColumn+".3", 60), IntPDU(levelColumn+".4", -100),
		},
		nameColumn: {
			StrPDU(nameColumn+".1", "Black Toner"), StrPDU(nameColumn+".2", "Cyan Toner"),
			StrPDU(nameColumn+".3", "Magenta Toner"), StrPDU(nameColumn+".4", "Yellow Toner"),
		},
		prtMarkerSuppliesEntry: append(standardSupplyRows("1.1", "Toner Black", 3, 20, 0), standardSupplyRows("1.5", "Waste Toner", 4, 100, 0)...),
	}}

	supplies, source, err := suppliesWithStrategy(session, "Ricoh", "builtin:ricoh")

	if err != nil || source != SupplySourceVendor || len(supplies) != 4 {
		t.Fatalf("Ricoh snapshot with sentinels = %+v, %v, %v", supplies, source, err)
	}
	if cyan := supplies[1]; cyan.Pct != nil || cyan.Status != "some" || cyan.Color != "Cyan" {
		t.Fatalf("cyan -3 = %+v, want status some without a percentage", cyan)
	}
	if yellow := supplies[3]; yellow.Pct != nil || yellow.Status != "low" || yellow.Color != "Yellow" {
		t.Fatalf("yellow -100 = %+v, want status low without a percentage", yellow)
	}
}

func TestSupplyNamesDecodeHungarianPanelCharset(t *testing.T) {
	standard := collectSupplies(standardSupplyRows("1.1", "S\xe1rga fest\xe9k", 3, 40, 0), nil)
	if len(standard) != 1 || standard[0].Description != "Sárga festék" || standard[0].Color != "Yellow" {
		t.Fatalf("standard Hungarian supply = %+v", standard)
	}

	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	private := collectRicohSupplies(&fakeSession{walks: map[string][]PDU{
		levelColumn: {IntPDU(levelColumn+".2", 30)},
		nameColumn:  {StrPDU(nameColumn+".2", "Ci\xe1nk\xe9k fest\xe9k")},
	}})
	if len(private) != 1 || private[0].Description != "Ciánkék festék" || private[0].Color != "Cyan" {
		t.Fatalf("private Hungarian supply = %+v", private)
	}
}

func TestCollectMarkerColorModeUsesCompleteRFC3805CapabilityRows(t *testing.T) {
	tests := []struct {
		name  string
		walks map[string][]PDU
		want  DeviceColorMode
	}{
		{name: "monochrome", walks: map[string][]PDU{
			OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", 1)},
			OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.1", 0)},
		}, want: DeviceColorModeMonochromeCertified},
		{name: "process color", walks: map[string][]PDU{
			OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", 4)},
			OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.1", 0)},
		}, want: DeviceColorModeColorCertified},
		{name: "spot color", walks: map[string][]PDU{
			OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", 1)},
			OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.1", 1)},
		}, want: DeviceColorModeColorCertified},
		{name: "mismatched rows", walks: map[string][]PDU{
			OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", 1)},
			OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.2", 0)},
		}, want: DeviceColorModeUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := collectMarkerColorMode(&fakeSession{walks: test.walks}); got != test.want {
				t.Fatalf("collectMarkerColorMode() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCollectSuppliesAcceptsPrivateBlackOnlyWithLiveMonochromeProof(t *testing.T) {
	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	session := &fakeSession{walks: map[string][]PDU{
		levelColumn:               {IntPDU(levelColumn+".1", 72)},
		nameColumn:                {StrPDU(nameColumn+".1", "Black Toner")},
		OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", 1)},
		OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.1", 0)},
	}}

	supplies, source, err := suppliesWithStrategy(session, "Ricoh", "builtin:ricoh")

	if err != nil || source != SupplySourceVendor || len(supplies) != 1 || supplies[0].Pct == nil ||
		*supplies[0].Pct != 72 {
		t.Fatalf("live-certified black-only snapshot = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesRejectsBlackOnlyWhenLiveMarkerIsColorCapable(t *testing.T) {
	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	session := &fakeSession{walks: map[string][]PDU{
		levelColumn:               {IntPDU(levelColumn+".1", 72)},
		nameColumn:                {StrPDU(nameColumn+".1", "Black Toner")},
		OIDPrtMarkerProcessColors: {IntPDU(OIDPrtMarkerProcessColors+".1.1", 4)},
		OIDPrtMarkerSpotColors:    {IntPDU(OIDPrtMarkerSpotColors+".1.1", 0)},
		prtMarkerSuppliesEntry: {
			StrPDU(supplyOID("6", "1.1"), "Standard Black Cartridge"),
			IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 45),
			IntPDU(supplyOID("8", "1.1"), 100), IntPDU(supplyOID("7", "1.1"), 19),
		},
	}}

	supplies, source, err := suppliesWithStrategy(session, "Ricoh", "builtin:ricoh")

	if err == nil || source != SupplySourceStandardFallback || len(supplies) != 0 {
		t.Fatalf("color-capable black-only snapshot = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesWithDefinitionsAcceptsSignedBlackOnlySetWithoutColorMode(t *testing.T) {
	const tonerOID = "1.3.6.1.4.1.55555.3.0"
	session := &fakeSession{scalars: map[string]PDU{tonerOID: IntPDU(tonerOID, 81)}}
	definitions := []modeldefs.ScalarTonerDefinition{{
		OID: tonerOID, Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger,
	}}

	supplies, source, err := CollectSuppliesWithDefinitionsAndColorMode(
		session, "ACME", modeldefs.TonerStrategyScalarV1, definitions, nil, DeviceColorModeUnknown,
	)

	if err != nil || source != SupplySourceVendor || len(supplies) != 1 || supplies[0].Pct == nil ||
		*supplies[0].Pct != 81 {
		t.Fatalf("signed black-only result = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesWithDefinitionsRejectsMalformedPartialSignedColorSet(t *testing.T) {
	const blackOID = "1.3.6.1.4.1.55555.3.1"
	const cyanOID = "1.3.6.1.4.1.55555.3.2"
	session := &fakeSession{scalars: map[string]PDU{
		blackOID: IntPDU(blackOID, 81), cyanOID: IntPDU(cyanOID, 62),
	}}
	definitions := []modeldefs.ScalarTonerDefinition{
		{OID: blackOID, Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger},
		{OID: cyanOID, Name: "Cyan Toner", Color: "cyan", ValueType: modeldefs.ScalarValueInteger},
	}

	supplies, source, err := CollectSuppliesWithDefinitionsAndColorMode(
		session, "ACME", modeldefs.TonerStrategyScalarV1, definitions, nil, DeviceColorModeUnknown,
	)

	if err != nil || source != SupplySourceStandardFallback || len(supplies) != 0 {
		t.Fatalf("partial signed color set = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesWithStrategyRejectsPartialChromaticVendorSnapshot(t *testing.T) {
	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	session := &fakeSession{walks: map[string][]PDU{
		levelColumn: {
			IntPDU(levelColumn+".1", 72), IntPDU(levelColumn+".2", 55),
		},
		nameColumn: {
			StrPDU(nameColumn+".1", "Black Toner"), StrPDU(nameColumn+".2", "Cyan Toner"),
		},
		prtMarkerSuppliesEntry: {
			StrPDU(supplyOID("6", "1.1"), "Standard Black Cartridge"),
			IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 45),
			IntPDU(supplyOID("8", "1.1"), 100), IntPDU(supplyOID("7", "1.1"), 19),
		},
	}}

	supplies, source, err := suppliesWithStrategy(session, "Ricoh", "builtin:ricoh")

	if err != nil || source != SupplySourceStandardFallback || len(supplies) != 1 ||
		supplies[0].Description != "Standard Black Cartridge" {
		t.Fatalf("partial private color snapshot = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesWithStrategyRejectsInvalidPrivatePercentage(t *testing.T) {
	levelColumn := ricohTonerRoot + ".5"
	nameColumn := ricohTonerRoot + ".2"
	session := &fakeSession{walks: map[string][]PDU{
		levelColumn: {IntPDU(levelColumn+".1", 255)},
		nameColumn:  {StrPDU(nameColumn+".1", "Black Toner")},
	}}

	supplies, source, err := suppliesWithStrategy(session, "Ricoh", "builtin:ricoh")

	if err != nil || source != SupplySourceStandardFallback || len(supplies) != 0 {
		t.Fatalf("invalid private percentage = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesWithStrategyRejectsNonTonerOnlyPrivateSnapshot(t *testing.T) {
	session := &fakeSession{scalars: map[string]PDU{
		pantumDrumOID: IntPDU(pantumDrumOID, 88),
	}}

	supplies, source, err := suppliesWithStrategy(session, "Pantum", "builtin:pantum")

	if err != nil || source != SupplySourceStandardFallback || len(supplies) != 0 {
		t.Fatalf("drum-only private snapshot = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesWithStrategyRejectsUnknownStrategy(t *testing.T) {
	_, _, err := suppliesWithStrategy(&fakeSession{}, "OEM", "remote:arbitrary-code")

	if err == nil {
		t.Fatal("suppliesWithStrategy() accepted an uncompiled strategy")
	}
}

func TestColorantJoinResolvesColor(t *testing.T) {
	pdus := []PDU{
		StrPDU(supplyOID("6", "1.1"), "Imaging Cartridge"),
		IntPDU(supplyOID("5", "1.1"), 3),
		IntPDU(supplyOID("9", "1.1"), 60),
		IntPDU(supplyOID("8", "1.1"), 100),
		IntPDU(supplyOID("7", "1.1"), 19),
		IntPDU(supplyOID("3", "1.1"), 2),
	}
	got := collectSupplies(pdus, map[string]string{"1.2": "magenta"})
	if len(got) != 1 || got[0].Color != "Magenta" {
		t.Fatalf("colorant join failed: %+v", got)
	}
}

func TestColorantJoinKeepsDeviceIndexesIndependent(t *testing.T) {
	pdus := []PDU{
		StrPDU(supplyOID("6", "1.1"), "Reservoir A"),
		IntPDU(supplyOID("5", "1.1"), 3),
		IntPDU(supplyOID("9", "1.1"), 60),
		IntPDU(supplyOID("8", "1.1"), 100),
		IntPDU(supplyOID("7", "1.1"), 19),
		IntPDU(supplyOID("3", "1.1"), 1),
		StrPDU(supplyOID("6", "2.1"), "Reservoir B"),
		IntPDU(supplyOID("5", "2.1"), 3),
		IntPDU(supplyOID("9", "2.1"), 70),
		IntPDU(supplyOID("8", "2.1"), 100),
		IntPDU(supplyOID("7", "2.1"), 19),
		IntPDU(supplyOID("3", "2.1"), 1),
	}
	got := collectSupplies(pdus, map[string]string{"1.1": "black", "2.1": "cyan"})
	if len(got) != 2 || got[0].Color != "Black" || got[1].Color != "Cyan" {
		t.Fatalf("device-scoped colorant join failed: %+v", got)
	}
}

func TestColorantMapRejectsMalformedAndKeepsFullRowKey(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		OIDPrtMarkerColorantVal: {
			StrPDU(OIDPrtMarkerColorantVal+".1.1", "black"),
			StrPDU(OIDPrtMarkerColorantVal+".2.1", "cyan"),
			StrPDU(OIDPrtMarkerColorantVal+".1", "magenta"),
		},
	}}
	got := colorantMap(sess)
	if len(got) != 2 || got["1.1"] != "black" || got["2.1"] != "cyan" {
		t.Fatalf("colorantMap() = %+v", got)
	}
}

func TestStandardSupplyKeepsProvenTonerWithBlankDescription(t *testing.T) {
	pdus := []PDU{
		StrPDU(supplyOID("6", "3.7"), "   "),
		IntPDU(supplyOID("5", "3.7"), 3),
		IntPDU(supplyOID("9", "3.7"), 42),
		IntPDU(supplyOID("8", "3.7"), 100),
		IntPDU(supplyOID("7", "3.7"), 19),
		IntPDU(supplyOID("3", "3.7"), 2),
	}
	got := collectSupplies(pdus, map[string]string{"3.2": "yellow"})
	if len(got) != 1 || got[0].Description != "Yellow Toner (3.7)" || got[0].Class != "toner" ||
		got[0].Color != "Yellow" || got[0].Pct == nil || *got[0].Pct != 42 {
		t.Fatalf("blank-description toner = %+v", got)
	}
}

func TestStandardSupplyRejectsUnclassifiedBlankRow(t *testing.T) {
	pdus := []PDU{
		IntPDU(supplyOID("9", "3.7"), 42),
		IntPDU(supplyOID("8", "3.7"), 100),
		IntPDU(supplyOID("7", "3.7"), 19),
	}
	if got := collectSupplies(pdus, nil); len(got) != 0 {
		t.Fatalf("unclassified blank row was invented: %+v", got)
	}
}

func TestStandardSupplyDisambiguatesSameNamedDuplicateReservoirs(t *testing.T) {
	pdus := []PDU{}
	for _, suffix := range []string{"1.4", "1.9"} {
		pdus = append(pdus,
			StrPDU(supplyOID("6", suffix), "Black Toner"),
			IntPDU(supplyOID("5", suffix), 3),
			IntPDU(supplyOID("9", suffix), 50),
			IntPDU(supplyOID("8", suffix), 100),
			IntPDU(supplyOID("7", suffix), 19),
			IntPDU(supplyOID("3", suffix), 1),
		)
	}
	got := collectSupplies(pdus, map[string]string{"1.1": "black"})
	if len(got) != 2 || got[0].Description != "Black Toner (1.4)" || got[1].Description != "Black Toner (1.9)" {
		t.Fatalf("same-named reservoirs were not disambiguated: %+v", got)
	}
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestOKIStandardSuppliesWinOverPrivateToner(t *testing.T) {
	private := map[string][]PDU{
		okiTonerCol:     {StrPDU(okiTonerCol+".1", "69")},
		okiTonerNameCol: {StrPDU(okiTonerNameCol+".1", "BLACK")},
	}
	withStandard := &fakeSession{walks: map[string][]PDU{
		okiTonerCol: private[okiTonerCol], okiTonerNameCol: private[okiTonerNameCol],
		prtMarkerSuppliesEntry: {
			StrPDU(supplyOID("6", "1.1"), "Black Toner Cartridge OKI DATA CORP"),
			IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 69), IntPDU(supplyOID("8", "1.1"), 100),
			IntPDU(supplyOID("7", "1.1"), 19),
			StrPDU(supplyOID("6", "1.2"), "Black Image Drum Unit OKI DATA CORP"),
			IntPDU(supplyOID("5", "1.2"), 9), IntPDU(supplyOID("9", "1.2"), 0), IntPDU(supplyOID("8", "1.2"), 100),
			IntPDU(supplyOID("7", "1.2"), 19),
		},
	}}
	got, err := CollectSuppliesFor(withStandard, "OKI")
	if err != nil {
		t.Fatalf("CollectSuppliesFor: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("supplies = %+v, want the standard toner and drum", got)
	}

	colorPrivate := &fakeSession{walks: map[string][]PDU{
		okiTonerCol: {
			StrPDU(okiTonerCol+".1", "40"), StrPDU(okiTonerCol+".2", "55"),
			StrPDU(okiTonerCol+".3", "33"), StrPDU(okiTonerCol+".4", "12"),
		},
		okiTonerNameCol: {
			StrPDU(okiTonerNameCol+".1", "BLACK"), StrPDU(okiTonerNameCol+".2", "CYAN"),
			StrPDU(okiTonerNameCol+".3", "MAGENTA"), StrPDU(okiTonerNameCol+".4", "YELLOW"),
		},
	}}
	privateOnly, err := CollectSuppliesFor(colorPrivate, "OKI")
	if err != nil {
		t.Fatalf("CollectSuppliesFor without a standard table: %v", err)
	}
	if len(privateOnly) != 4 {
		t.Fatalf("supplies = %+v, want the private K/C/M/Y toners", privateOnly)
	}
	wantPct(t, privateOnly[0], "Black", 40)
}
