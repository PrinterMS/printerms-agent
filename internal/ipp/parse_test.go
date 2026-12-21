package ipp

import (
	"reflect"
	"testing"

	"github.com/OpenPrinting/goipp"
)

func parseAllSignals(attributes goipp.Attributes, expectedSerial string) (Snapshot, error) {
	counter, err := parseCounterSnapshot(attributes, expectedSerial)
	if err != nil {
		return Snapshot{}, err
	}
	supplies, err := parseSupplySnapshot(attributes, expectedSerial)
	if err != nil {
		return Snapshot{}, err
	}
	status, err := parseStatusSnapshot(attributes, expectedSerial)
	if err != nil {
		return Snapshot{}, err
	}
	merged := counter
	merged.ColorSupported, merged.Supplies = supplies.ColorSupported, supplies.Supplies
	merged.State, merged.Reasons, merged.ReasonsComplete = status.State, status.Reasons, status.ReasonsComplete
	return merged, nil
}

func TestParseSnapshotsNormalizeCounterSuppliesAndReasons(t *testing.T) {
	attributes := goipp.Attributes{}
	attributes.Add(goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-42")))
	attributes.Add(goipp.MakeAttribute("printer-impressions-completed", goipp.TagInteger, goipp.Integer(123456)))
	attributes.Add(goipp.MakeAttribute("color-supported", goipp.TagBoolean, goipp.Boolean(true)))
	supplies := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("type=toner;maxcapacity=100;level=73;colorantname=black;unit=percent;"))
	supplies.Values.Add(goipp.TagString,
		goipp.Binary("type=inkCartridge;maxcapacity=1000;level=250;colorantname=cyan;unit=milliliters;"))
	supplies.Values.Add(goipp.TagString,
		goipp.Binary("type=inkCartridge;maxcapacity=1000;level=500;colorantname=magenta;unit=milliliters;"))
	supplies.Values.Add(goipp.TagString,
		goipp.Binary("type=inkCartridge;maxcapacity=1000;level=750;colorantname=yellow;unit=milliliters;"))
	attributes.Add(supplies)
	attributes.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(5)))
	reasons := goipp.MakeAttribute("printer-state-reasons", goipp.TagKeyword, goipp.String("media-jam-error"))
	reasons.Values.Add(goipp.TagKeyword, goipp.String("toner-low-warning"))
	attributes.Add(reasons)

	snapshot, err := parseAllSignals(attributes, "SER-42")
	if err != nil {
		t.Fatalf("parse error = %v", err)
	}
	if snapshot.Counter == nil || *snapshot.Counter != 123456 || snapshot.State != "stopped" || !snapshot.ReasonsComplete {
		t.Fatalf("unexpected core snapshot: %+v", snapshot)
	}
	if len(snapshot.Supplies) != 4 || snapshot.Supplies[0].Pct == nil || *snapshot.Supplies[0].Pct != 73 ||
		snapshot.Supplies[1].Pct == nil || *snapshot.Supplies[1].Pct != 25 || snapshot.Supplies[1].Class != "toner" {
		t.Fatalf("unexpected supplies: %+v", snapshot.Supplies)
	}
	if len(snapshot.Reasons) != 2 || snapshot.Reasons[0] != (Reason{Keyword: "media-jam", Severity: 3}) ||
		snapshot.Reasons[1] != (Reason{Keyword: "toner-low", Severity: 4}) {
		t.Fatalf("unexpected reasons: %+v", snapshot.Reasons)
	}
}

func TestParseReasonsNormalizesIdentityAndAppliesRFC8011Severity(t *testing.T) {
	tests := []struct {
		name         string
		keyword      string
		printerState string
		want         Reason
	}{
		{name: "error suffix", keyword: "media-jam-error", printerState: "idle", want: Reason{Keyword: "media-jam", Severity: 3}},
		{name: "warning suffix", keyword: "toner-low-warning", printerState: "stopped", want: Reason{Keyword: "toner-low", Severity: 4}},
		{name: "report suffix", keyword: "connecting-to-device-report", printerState: "stopped", want: Reason{Keyword: "connecting-to-device", Severity: 1}},
		{name: "unsuffixed stopped", keyword: "door-open", printerState: "stopped", want: Reason{Keyword: "door-open", Severity: 3}},
		{name: "unsuffixed processing", keyword: "door-open", printerState: "processing", want: Reason{Keyword: "door-open", Severity: 4}},
		{name: "unsuffixed unknown state", keyword: "vendor-condition", want: Reason{Keyword: "vendor-condition", Severity: 1}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attribute := goipp.MakeAttribute("printer-state-reasons", goipp.TagKeyword, goipp.String(test.keyword))
			reasons, complete, err := parseReasons(attribute, test.printerState)
			if err != nil || !complete || len(reasons) != 1 || reasons[0] != test.want {
				t.Fatalf("parseReasons() = %+v, %t, %v; want %+v", reasons, complete, err, test.want)
			}
		})
	}
}

func TestParseReasonsRejectsConflictingSeverityForSameCondition(t *testing.T) {
	attribute := goipp.MakeAttribute("printer-state-reasons", goipp.TagKeyword, goipp.String("media-jam-warning"))
	attribute.Values.Add(goipp.TagKeyword, goipp.String("media-jam-error"))

	if _, complete, err := parseReasons(attribute, "stopped"); err == nil || complete {
		t.Fatalf("parseReasons() accepted contradictory severity variants: complete=%t err=%v", complete, err)
	}
}

func TestParseReasonsRejectsDuplicateNone(t *testing.T) {
	attribute := goipp.MakeAttribute("printer-state-reasons", goipp.TagKeyword, goipp.String("none"))
	attribute.Values.Add(goipp.TagKeyword, goipp.String("none"))

	if _, complete, err := parseReasons(attribute, "idle"); err == nil || complete {
		t.Fatalf("parseReasons() accepted duplicate none: complete=%t err=%v", complete, err)
	}
}

func TestParseSupplySnapshotRejectsPartialOrAmbiguousCartridgeSets(t *testing.T) {
	base := func(supplies goipp.Attribute) goipp.Attributes {
		return goipp.Attributes{
			goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-TONER")),
			supplies,
		}
	}
	partialColor := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("type=toner;maxcapacity=100;level=70;colorantname=black;unit=percent;"))
	partialColor.Values.Add(goipp.TagString,
		goipp.Binary("type=toner;maxcapacity=100;level=40;colorantname=cyan;unit=percent;"))
	duplicateBlack := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("type=toner;maxcapacity=100;level=70;colorantname=black;unit=percent;"))
	duplicateBlack.Values.Add(goipp.TagString,
		goipp.Binary("type=toner;maxcapacity=100;level=40;colorantname=black;unit=percent;"))
	nonToner := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("type=opc;maxcapacity=100;level=70;colorantname=black;unit=percent;"))

	for name, attributes := range map[string]goipp.Attributes{
		"partial color": base(partialColor), "duplicate black": base(duplicateBlack),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseSupplySnapshot(attributes, "SER-TONER"); err == nil {
				t.Fatal("parseSupplySnapshot() accepted an incomplete toner set")
			}
		})
	}
	nonTonerSnapshot, err := parseSupplySnapshot(base(nonToner), "SER-TONER")
	if err != nil || len(nonTonerSnapshot.Supplies) != 0 {
		t.Fatalf("non-toner-only snapshot = %+v, %v; want no tracked supplies", nonTonerSnapshot.Supplies, err)
	}
}

func TestParseSupplySnapshotNamesTheSameInvalidFieldOnEveryRun(t *testing.T) {
	attributes := goipp.Attributes{
		goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-TONER")),
		goipp.MakeAttribute("printer-supply", goipp.TagString,
			goipp.Binary("type=toner;level=x;maxcapacity=y;colorantname=black;")),
	}
	const want = "printer-supply: value contains invalid level"
	for range 100 {
		if _, err := parseSupplySnapshot(attributes, "SER-TONER"); err == nil || err.Error() != want {
			t.Fatalf("parseSupplySnapshot() error = %v, want %q", err, want)
		}
	}
}

func TestParseSupplySnapshotIgnoresNonTonerRowsWithoutColorantIdentity(t *testing.T) {
	supplies := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("type=toner;maxcapacity=100;level=70;colorantname=black;unit=percent;"))
	for _, color := range []string{"cyan", "magenta", "yellow"} {
		supplies.Values.Add(goipp.TagString, goipp.Binary(
			"type=toner;maxcapacity=100;level=60;colorantname="+color+";unit=percent;"))
	}
	supplies.Values.Add(goipp.TagString,
		goipp.Binary("type=fuser;maxcapacity=100;level=96;class=supplyThatIsConsumed;unit=percent;"))
	supplies.Values.Add(goipp.TagString,
		goipp.Binary("type=wasteToner;maxcapacity=100;level=100;class=receptacleThatIsFilled;unit=percent;"))
	attributes := goipp.Attributes{
		goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-MIXED-SUPPLIES")),
		goipp.MakeAttribute("color-supported", goipp.TagBoolean, goipp.Boolean(true)),
		supplies,
	}

	snapshot, err := parseSupplySnapshot(attributes, "SER-MIXED-SUPPLIES")
	if err != nil || len(snapshot.Supplies) != 4 {
		t.Fatalf("mixed supply snapshot = %+v, %v; want four toner rows", snapshot.Supplies, err)
	}
}

func TestParseSupplySnapshotAcceptsIndexedDuplicateReservoirs(t *testing.T) {
	supplies := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("index=4;type=toner;maxcapacity=100;level=70;colorantname=black;unit=percent;"))
	supplies.Values.Add(goipp.TagString,
		goipp.Binary("index=9;type=toner;maxcapacity=100;level=40;colorantname=black;unit=percent;"))
	attributes := goipp.Attributes{
		goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-DUAL")),
		goipp.MakeAttribute("color-supported", goipp.TagBoolean, goipp.Boolean(false)),
		supplies,
	}

	snapshot, err := parseSupplySnapshot(attributes, "SER-DUAL")
	if err != nil || len(snapshot.Supplies) != 2 || snapshot.Supplies[0].Name != "black toner (4)" ||
		snapshot.Supplies[1].Name != "black toner (9)" {
		t.Fatalf("indexed duplicate supplies = %+v, %v", snapshot.Supplies, err)
	}
}

func TestParseSupplySnapshotRejectsDuplicateReservoirIndexes(t *testing.T) {
	supplies := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("index=4;type=toner;maxcapacity=100;level=70;colorantname=black;unit=percent;"))
	supplies.Values.Add(goipp.TagString,
		goipp.Binary("index=4;type=toner;maxcapacity=100;level=40;colorantname=black;unit=percent;"))
	attributes := goipp.Attributes{
		goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-DUAL")),
		goipp.MakeAttribute("color-supported", goipp.TagBoolean, goipp.Boolean(false)),
		supplies,
	}
	if _, err := parseSupplySnapshot(attributes, "SER-DUAL"); err == nil {
		t.Fatal("duplicate physical indexes were accepted")
	}
}

func TestParseSupplySnapshotRejectsUnprovenOrContradictoryColorCapability(t *testing.T) {
	blackOnly := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("type=toner;maxcapacity=100;level=70;colorantname=black;unit=percent;"))
	fullColor := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("type=toner;maxcapacity=100;level=70;colorantname=black;unit=percent;"))
	for _, color := range []string{"cyan", "magenta", "yellow"} {
		fullColor.Values.Add(goipp.TagString, goipp.Binary(
			"type=toner;maxcapacity=100;level=60;colorantname="+color+";unit=percent;"))
	}
	serial := goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-COLOR-MODE"))
	tests := []struct {
		name       string
		capability *bool
		supplies   goipp.Attribute
	}{
		{name: "black only without capability", supplies: blackOnly},
		{name: "black only on color device", capability: new(true), supplies: blackOnly},
		{name: "KCMY on monochrome device", capability: new(false), supplies: fullColor},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attributes := goipp.Attributes{serial}
			if test.capability != nil {
				attributes = append(attributes, goipp.MakeAttribute(
					"color-supported", goipp.TagBoolean, goipp.Boolean(*test.capability)))
			}
			attributes = append(attributes, test.supplies)
			if _, err := parseSupplySnapshot(attributes, "SER-COLOR-MODE"); err == nil {
				t.Fatal("parseSupplySnapshot() accepted contradictory or unproven color capability")
			}
		})
	}
}

func TestParseSupplySnapshotAcceptsKCMYWithoutColorCapability(t *testing.T) {
	supplies := goipp.MakeAttribute("printer-supply", goipp.TagString,
		goipp.Binary("type=toner;maxcapacity=100;level=70;colorantname=black;unit=percent;"))
	for _, color := range []string{"cyan", "magenta", "yellow"} {
		supplies.Values.Add(goipp.TagString, goipp.Binary(
			"type=toner;maxcapacity=100;level=60;colorantname="+color+";unit=percent;"))
	}
	attributes := goipp.Attributes{
		goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-COLOR")), supplies,
	}

	snapshot, err := parseSupplySnapshot(attributes, "SER-COLOR")

	if err != nil || len(snapshot.Supplies) != 4 {
		t.Fatalf("KCMY snapshot = %+v, %v", snapshot.Supplies, err)
	}
}

func TestParseSnapshotAcceptsDeviceIDSerial(t *testing.T) {
	attributes := goipp.Attributes{}
	attributes.Add(goipp.MakeAttribute("printer-device-id", goipp.TagText,
		goipp.String("MFG:Example;MDL:Laser;SN:SER-99;")))
	attributes.Add(goipp.MakeAttribute("printer-state-reasons", goipp.TagKeyword, goipp.String("none")))

	snapshot, err := parseStatusSnapshot(attributes, "SER-99")
	if err != nil {
		t.Fatalf("parse error = %v", err)
	}
	if snapshot.Serial != "SER-99" || snapshot.Manufacturer != "Example" || snapshot.Model != "Laser" ||
		!snapshot.ReasonsComplete || len(snapshot.Reasons) != 0 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
}

func TestParseStatusSnapshotIsolatesMalformedStateAndReasons(t *testing.T) {
	identity := goipp.Attribute{Name: "printer-serial-number", Values: goipp.Values{
		{T: goipp.TagText, V: goipp.String("SER-STATUS")},
	}}
	tests := []struct {
		name         string
		attributes   goipp.Attributes
		wantState    string
		wantReasons  []Reason
		wantComplete bool
	}{
		{
			name: "malformed state preserves complete reasons",
			attributes: goipp.Attributes{
				identity,
				{Name: "printer-state", Values: goipp.Values{{T: goipp.TagInteger, V: goipp.Integer(99)}}},
				{Name: "printer-state-reasons", Values: goipp.Values{
					{T: goipp.TagKeyword, V: goipp.String("fuser-error")},
				}},
			},
			wantReasons:  []Reason{{Keyword: "fuser", Severity: 3}},
			wantComplete: true,
		},
		{
			name: "malformed reasons preserve state without clear authority",
			attributes: goipp.Attributes{
				identity,
				{Name: "printer-state", Values: goipp.Values{{T: goipp.TagEnum, V: goipp.Integer(5)}}},
				{Name: "printer-state-reasons", Values: goipp.Values{
					{T: goipp.TagText, V: goipp.String("fuser-error")},
				}},
			},
			wantState: "stopped",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			snapshot, err := parseStatusSnapshot(test.attributes, "SER-STATUS")
			if err != nil {
				t.Fatalf("parseStatusSnapshot() error = %v", err)
			}
			if snapshot.State != test.wantState || snapshot.ReasonsComplete != test.wantComplete ||
				!reflect.DeepEqual(snapshot.Reasons, test.wantReasons) {
				t.Fatalf("snapshot = %+v, want state=%q reasons=%+v complete=%t",
					snapshot, test.wantState, test.wantReasons, test.wantComplete)
			}
		})
	}
}

func TestParseSnapshotDiscoversIdentityWithoutExpectedSerial(t *testing.T) {
	attributes := goipp.Attributes{}
	attributes.Add(goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-DISCOVER")))
	attributes.Add(goipp.MakeAttribute("printer-make-and-model", goipp.TagText, goipp.String("Kyocera ECOSYS M3645idn")))

	snapshot, err := parseIdentitySnapshot(attributes, "")
	if err != nil {
		t.Fatalf("parse error = %v", err)
	}
	if snapshot.Serial != "SER-DISCOVER" || snapshot.Model != "Kyocera ECOSYS M3645idn" {
		t.Fatalf("discovered identity = %+v", snapshot)
	}
}

func TestIdentityParsingIgnoresAMalformedCounterThatCounterParsingRejects(t *testing.T) {
	attributes := goipp.Attributes{
		goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-IDENTITY")),
		goipp.MakeAttribute("printer-impressions-completed", goipp.TagInteger, goipp.Integer(-1)),
	}
	identity, err := parseIdentitySnapshot(attributes, "")
	if err != nil || identity.Serial != "SER-IDENTITY" {
		t.Fatalf("parseIdentitySnapshot() = %+v, %v", identity, err)
	}
	if _, err := parseCounterSnapshot(attributes, "SER-IDENTITY"); err == nil {
		t.Fatal("full telemetry parser accepted the invalid counter")
	}
}

func TestEachTelemetryParserIgnoresMalformedAttributesOfAnotherKind(t *testing.T) {
	attributes := goipp.Attributes{
		goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-ISOLATED")),
		goipp.MakeAttribute("printer-impressions-completed", goipp.TagInteger, goipp.Integer(42)),
		goipp.MakeAttribute("printer-supply", goipp.TagText, goipp.String("malformed")),
	}
	snapshot, err := parseCounterSnapshot(attributes, "SER-ISOLATED")
	if err != nil || snapshot.Counter == nil || *snapshot.Counter != 42 {
		t.Fatalf("parseCounterSnapshot() = %+v, %v", snapshot, err)
	}
	if _, err := parseSupplySnapshot(attributes, "SER-ISOLATED"); err == nil {
		t.Fatal("supply parser accepted its malformed authoritative attribute")
	}
}

func TestParseSnapshotRejectsIdentityAmbiguityAndMismatch(t *testing.T) {
	tests := []struct {
		name       string
		attributes goipp.Attributes
	}{
		{
			name: "conflicting identity attributes",
			attributes: goipp.Attributes{
				goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-A")),
				goipp.MakeAttribute("printer-device-id", goipp.TagText, goipp.String("SN:SER-B;")),
			},
		},
		{
			name: "wrong serial",
			attributes: goipp.Attributes{
				goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-B")),
			},
		},
		{name: "no serial", attributes: goipp.Attributes{}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseIdentitySnapshot(test.attributes, "SER-A"); err == nil {
				t.Fatal("parseIdentitySnapshot() accepted an unproven identity")
			}
		})
	}
}

func TestParseSnapshotRejectsMalformedAuthoritativeData(t *testing.T) {
	base := func(attribute goipp.Attribute) goipp.Attributes {
		return goipp.Attributes{
			goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-1")),
			attribute,
		}
	}
	tests := []struct {
		name               string
		attributes         goipp.Attributes
		reasonsQuarantined bool
	}{
		{
			name:       "negative counter",
			attributes: base(goipp.MakeAttribute("printer-impressions-completed", goipp.TagInteger, goipp.Integer(-1))),
		},
		{
			name:       "counter with enum tag",
			attributes: base(goipp.MakeAttribute("printer-impressions-completed", goipp.TagEnum, goipp.Integer(12))),
		},
		{
			name: "missing supply max",
			attributes: base(goipp.MakeAttribute("printer-supply", goipp.TagString,
				goipp.Binary("type=toner;level=50;colorantname=black;"))),
		},
		{
			name: "supply control character",
			attributes: base(goipp.MakeAttribute("printer-supply", goipp.TagString,
				goipp.Binary("type=toner;maxcapacity=100;level=50;colorantname=black;\n"))),
		},
		{
			name: "supply wrong syntax tag",
			attributes: base(goipp.MakeAttribute("printer-supply", goipp.TagText,
				goipp.String("type=toner;maxcapacity=100;level=50;colorantname=black;"))),
		},
		{
			name: "none mixed with fault",
			attributes: func() goipp.Attributes {
				reasons := goipp.MakeAttribute("printer-state-reasons", goipp.TagKeyword, goipp.String("none"))
				reasons.Values.Add(goipp.TagKeyword, goipp.String("media-jam-error"))
				return base(reasons)
			}(),
			reasonsQuarantined: true,
		},
		{
			name: "duplicate attribute",
			attributes: goipp.Attributes{
				goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-1")),
				goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(3)),
				goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(4)),
			},
		},
		{
			name: "conflicting device manufacturers",
			attributes: base(goipp.MakeAttribute("printer-device-id", goipp.TagText,
				goipp.String("MFG:Example;MANUFACTURER:Different;MDL:Laser;SN:SER-1;"))),
		},
		{
			name: "make and model wrong syntax",
			attributes: base(goipp.MakeAttribute("printer-make-and-model", goipp.TagName,
				goipp.String("Example Laser"))),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			snapshot, err := parseAllSignals(test.attributes, "SER-1")
			if err == nil && (!test.reasonsQuarantined || snapshot.ReasonsComplete) {
				t.Fatal("production parsers accepted malformed data")
			}
		})
	}
}

func TestParseIdentityReadsMainFirmwareWithoutFailingOnMalformedValues(t *testing.T) {
	list := goipp.MakeAttribute("printer-firmware-string-version", goipp.TagText, goipp.String(" 13.01 "))
	list.Values.Add(goipp.TagText, goipp.String("2.0"))
	tests := []struct {
		name      string
		attribute goipp.Attribute
		want      string
	}{
		{name: "main controller first", attribute: list, want: "13.01"},
		{name: "name syntax", attribute: goipp.MakeAttribute("printer-firmware-string-version", goipp.TagName, goipp.String("04.50.Zd.00")), want: "04.50.Zd.00"},
		{name: "integer syntax", attribute: goipp.MakeAttribute("printer-firmware-string-version", goipp.TagInteger, goipp.Integer(7)), want: ""},
		{name: "no digits", attribute: goipp.MakeAttribute("printer-firmware-string-version", goipp.TagText, goipp.String("unknown")), want: ""},
		{name: "control character", attribute: goipp.MakeAttribute("printer-firmware-string-version", goipp.TagText, goipp.String("1.0\a")), want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attributes := goipp.Attributes{
				goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-FW")),
				test.attribute,
			}
			snapshot, err := parseIdentitySnapshot(attributes, "")
			if err != nil || snapshot.Serial != "SER-FW" || snapshot.Firmware != test.want {
				t.Fatalf("parseIdentitySnapshot() = %+v, %v; want firmware %q", snapshot, err, test.want)
			}
		})
	}
}

func TestParseSupplySnapshotAcceptsMonoBlackTonerAndKeepsAnUnknownLevelUnknown(t *testing.T) {
	attributes := goipp.Attributes{
		goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-SENTINEL")),
		goipp.MakeAttribute("color-supported", goipp.TagBoolean, goipp.Boolean(false)),
		goipp.MakeAttribute("printer-supply", goipp.TagString,
			goipp.Binary("type=toner;maxcapacity=-2;level=-3;colorantname=black;")),
	}
	snapshot, err := parseSupplySnapshot(attributes, "SER-SENTINEL")
	if err != nil || len(snapshot.Supplies) != 1 {
		t.Fatalf("parseSupplySnapshot() = %+v, %v", snapshot, err)
	}
	supply := snapshot.Supplies[0]
	if supply.Pct != nil || supply.LevelRaw != nil || supply.MaxCapacity != nil || supply.Status != "some" {
		t.Fatalf("sentinel was misrepresented: %+v", supply)
	}
}
