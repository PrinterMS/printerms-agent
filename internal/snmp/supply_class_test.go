package snmp

import "testing"

// ADR-0118
func TestKonicaMinoltaStapleCartridgeIsNotToner(t *testing.T) {
	walks := markerColumns(1)
	walks[prtMarkerSuppliesEntry] = supplyWalk(
		tonerRow("1.1", "Toner (Black)", 86),
		[]PDU{StrPDU(supplyOID("6", "1.10"), "Staple Cartridge"), IntPDU(supplyOID("5", "1.10"), 32),
			IntPDU(supplyOID("9", "1.10"), -3), IntPDU(supplyOID("8", "1.10"), -2), IntPDU(supplyOID("7", "1.10"), 1)},
	)
	session := &fakeSession{
		scalars: kmScalars(kmCell("1", "1", 97365), kmCell("1", "2", 1230508)),
		walks:   walks,
	}

	supplies, _, err := suppliesWithStrategy(session, "Konica Minolta", "builtin:auto")

	if err != nil || len(supplies) != 2 {
		t.Fatalf("bizhub with staples = %+v, %v", supplies, err)
	}
	if colors := tonerColors(supplies); len(colors) != 1 || colors[0] != "Black" || *supplies[0].Pct != 86 {
		t.Fatalf("toner = %+v, want one black toner at 86%%", supplies)
	}
	if supplies[1].Class != "other" {
		t.Fatalf("staple cartridge class = %q, want other", supplies[1].Class)
	}
}

// ADR-0118
func TestSupplyClassForFinishingAndInk(t *testing.T) {
	for _, test := range []struct {
		supplyType  int64
		description string
		want        string
	}{
		{32, "Staple Cartridge", "other"},
		{29, "Stitching Wire", "other"},
		{26, "Punch Waste", "waste"},
		{5, "Black", "toner"},
		{1, "Staple Cartridge", "other"},
		{1, "Toner Cartridge", "toner"},
		{20, "Imaging Drum", "drum"},
	} {
		if got := classFor(IntPDU("x", test.supplyType), test.description); got != test.want {
			t.Errorf("classFor(%d, %q) = %q, want %q", test.supplyType, test.description, got, test.want)
		}
	}
}
