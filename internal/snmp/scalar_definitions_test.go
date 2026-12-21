package snmp

import (
	"errors"
	"math"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

func TestCollectScalarCountersUsesFirstValidAndRequiresEverySumComponent(t *testing.T) {
	const (
		serialOID = "1.3.6.1.4.1.55555.1.0"
		totalOne  = "1.3.6.1.4.1.55555.2.0"
		totalTwo  = "1.3.6.1.4.1.55555.2.1"
		monoOne   = "1.3.6.1.4.1.55555.3.0"
		monoTwo   = "1.3.6.1.4.1.55555.3.1"
	)
	definition := &modeldefs.ScalarCounterDefinition{
		Metrics: []modeldefs.ScalarCounterMetric{
			{Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst, ValueType: modeldefs.ScalarValueDecimalString, OIDs: []string{totalOne, totalTwo}},
			{Metric: "mono", Aggregation: modeldefs.ScalarAggregationSum, ValueType: modeldefs.ScalarValueInteger, OIDs: []string{monoOne, monoTwo}},
		},
	}
	complete := &fakeSession{scalars: map[string]PDU{
		serialOID: StrPDU(serialOID, "  ACME-001\x00 "),
		totalOne:  StrPDU(totalOne, "not-a-count"),
		totalTwo:  StrPDU(totalTwo, "001234"),
		monoOne:   IntPDU(monoOne, 500),
		monoTwo:   IntPDU(monoTwo, 700),
	}}
	partial := &fakeSession{scalars: map[string]PDU{monoOne: IntPDU(monoOne, 500)}}

	counters := collectScalarCounters(complete, definition)
	partialCounters := collectScalarCounters(partial, definition)

	wantInt(t, counters.Total, 1234, "total")
	wantInt(t, counters.Mono, 1200, "mono")
	if serial := CollectDefinedSerial(complete, []string{serialOID}); serial != "ACME-001" {
		t.Fatalf("serial = %q, want ACME-001", serial)
	}
	if partialCounters.Mono != nil {
		t.Fatalf("partial required sum = %d, want nil", *partialCounters.Mono)
	}
}

func TestCollectScalarCountersRejectsOverflowAndNegativeValues(t *testing.T) {
	const firstOID = "1.3.6.1.4.1.55555.1.0"
	const secondOID = "1.3.6.1.4.1.55555.2.0"
	definition := &modeldefs.ScalarCounterDefinition{Metrics: []modeldefs.ScalarCounterMetric{{
		Metric: "total", Aggregation: modeldefs.ScalarAggregationSum,
		ValueType: modeldefs.ScalarValueInteger, OIDs: []string{firstOID, secondOID},
	}}}

	for name, values := range map[string][2]int64{
		"overflow": {math.MaxInt64, 1},
		"negative": {100, -1},
	} {
		t.Run(name, func(t *testing.T) {
			session := &fakeSession{scalars: map[string]PDU{
				firstOID: IntPDU(firstOID, values[0]), secondOID: IntPDU(secondOID, values[1]),
			}}

			counters := collectScalarCounters(session, definition)

			if counters.Total != nil {
				t.Fatalf("total = %d, want nil", *counters.Total)
			}
		})
	}
}

func TestCollectScalarTonersIsAllOrNothing(t *testing.T) {
	const blackOID = "1.3.6.1.4.1.55555.1.0"
	const cyanOID = "1.3.6.1.4.1.55555.2.0"
	definitions := []modeldefs.ScalarTonerDefinition{
		{OID: blackOID, Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger},
		{OID: cyanOID, Name: "Cyan Toner", Color: "cyan", ValueType: modeldefs.ScalarValueDecimalString},
	}
	complete := &fakeSession{scalars: map[string]PDU{
		blackOID: IntPDU(blackOID, 82), cyanOID: StrPDU(cyanOID, "41"),
	}}
	invalid := &fakeSession{scalars: map[string]PDU{
		blackOID: IntPDU(blackOID, 82), cyanOID: StrPDU(cyanOID, "101"),
	}}

	supplies, completeOK := collectScalarToners(complete, definitions)
	invalidSupplies, invalidOK := collectScalarToners(invalid, definitions)

	if !completeOK || len(supplies) != 2 {
		t.Fatalf("complete supplies = %+v, complete %t", supplies, completeOK)
	}
	wantPct(t, supplies[0], "black", 82)
	wantPct(t, supplies[1], "cyan", 41)
	if invalidOK || len(invalidSupplies) != 0 {
		t.Fatalf("invalid supplies = %+v, complete %t", invalidSupplies, invalidOK)
	}
}

func TestCollectScalarTonersSupportsExactLevelCapacityRatio(t *testing.T) {
	const (
		blackLevel = "1.3.6.1.4.1.55555.1.0"
		blackMax   = "1.3.6.1.4.1.55555.1.1"
		cyanLevel  = "1.3.6.1.4.1.55555.2.0"
		cyanMax    = "1.3.6.1.4.1.55555.2.1"
	)
	definitions := []modeldefs.ScalarTonerDefinition{
		{Mode: modeldefs.ScalarTonerModeRatio, LevelOID: blackLevel, CapacityOID: blackMax, Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger},
		{Mode: modeldefs.ScalarTonerModeRatio, LevelOID: cyanLevel, CapacityOID: cyanMax, Name: "Cyan Toner", Color: "cyan", ValueType: modeldefs.ScalarValueInteger},
	}
	complete := &fakeSession{scalars: map[string]PDU{
		blackLevel: IntPDU(blackLevel, 1), blackMax: IntPDU(blackMax, 8),
		cyanLevel: IntPDU(cyanLevel, math.MaxInt64-1), cyanMax: IntPDU(cyanMax, math.MaxInt64),
	}}
	overCapacity := &fakeSession{scalars: map[string]PDU{
		blackLevel: IntPDU(blackLevel, 9), blackMax: IntPDU(blackMax, 8),
		cyanLevel: IntPDU(cyanLevel, 1), cyanMax: IntPDU(cyanMax, 2),
	}}

	supplies, completeOK := collectScalarToners(complete, definitions)
	invalid, invalidOK := collectScalarToners(overCapacity, definitions)

	if !completeOK || len(supplies) != 2 {
		t.Fatalf("ratio supplies = %+v, complete %t", supplies, completeOK)
	}
	wantPct(t, supplies[0], "black", 13)
	wantPct(t, supplies[1], "cyan", 100)
	if supplies[0].LevelRaw == nil || *supplies[0].LevelRaw != 1 ||
		supplies[0].MaxCapacity == nil || *supplies[0].MaxCapacity != 8 || supplies[0].Unit != "" {
		t.Fatalf("ratio raw evidence = %+v", supplies[0])
	}
	if invalidOK || len(invalid) != 0 {
		t.Fatalf("over-capacity ratio = %+v, complete %t", invalid, invalidOK)
	}
}

func TestCollectSuppliesWithDefinitionDispatchesRatioTonerV2(t *testing.T) {
	const levelOID = "1.3.6.1.4.1.55555.1.0"
	const capacityOID = "1.3.6.1.4.1.55555.1.1"
	session := &fakeSession{scalars: map[string]PDU{
		levelOID: IntPDU(levelOID, 3), capacityOID: IntPDU(capacityOID, 4),
	}}
	definitions := []modeldefs.ScalarTonerDefinition{{
		Mode: modeldefs.ScalarTonerModeRatio, LevelOID: levelOID, CapacityOID: capacityOID,
		Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger,
	}}

	supplies, source, err := CollectSuppliesWithDefinitionsAndColorMode(
		session, "ACME", modeldefs.TonerStrategyScalarV2, definitions, nil, DeviceColorModeUnknown,
	)
	if err != nil || source != SupplySourceVendor || len(supplies) != 1 ||
		supplies[0].Pct == nil || *supplies[0].Pct != 75 {
		t.Fatalf("CollectSuppliesWithDefinitionsAndColorMode() = %+v, %v, %v", supplies, source, err)
	}
}

func TestCollectSuppliesWithDefinitionFallsBackWhenRatioSetIsInvalid(t *testing.T) {
	const levelOID = "1.3.6.1.4.1.55555.1.0"
	const capacityOID = "1.3.6.1.4.1.55555.1.1"
	session := &fakeSession{
		scalars: map[string]PDU{
			levelOID: IntPDU(levelOID, 101), capacityOID: IntPDU(capacityOID, 100),
		},
		walks: map[string][]PDU{prtMarkerSuppliesEntry: {
			StrPDU(supplyOID("6", "1.1"), "Black Cartridge"),
			IntPDU(supplyOID("5", "1.1"), 3), IntPDU(supplyOID("9", "1.1"), 40),
			IntPDU(supplyOID("8", "1.1"), 100), IntPDU(supplyOID("7", "1.1"), 19),
		}},
	}
	definitions := []modeldefs.ScalarTonerDefinition{{
		Mode: modeldefs.ScalarTonerModeRatio, LevelOID: levelOID, CapacityOID: capacityOID,
		Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger,
	}}

	supplies, source, err := CollectSuppliesWithDefinitionsAndColorMode(
		session, "ACME", modeldefs.TonerStrategyScalarV2, definitions, nil, DeviceColorModeUnknown,
	)
	if err != nil || source != SupplySourceStandardFallback || len(supplies) != 1 ||
		supplies[0].Pct == nil || *supplies[0].Pct != 40 {
		t.Fatalf("invalid ratio fallback = %+v, %v, %v", supplies, source, err)
	}
}

func TestExactRatioPercentageRejectsInvalidBounds(t *testing.T) {
	tests := []struct {
		level, capacity int64
		want            int
		valid           bool
	}{
		{level: 0, capacity: 1, want: 0, valid: true},
		{level: 1, capacity: 1, want: 100, valid: true},
		{level: -1, capacity: 100, valid: false},
		{level: 0, capacity: 0, valid: false},
		{level: 101, capacity: 100, valid: false},
	}
	for _, test := range tests {
		got, valid := exactRatioPercentage(test.level, test.capacity)
		if got != test.want || valid != test.valid {
			t.Errorf("exactRatioPercentage(%d, %d) = %d, %t; want %d, %t",
				test.level, test.capacity, got, valid, test.want, test.valid)
		}
	}
}

func TestCollectScalarErrorTextDistinguishesHealthyActiveAndIncomplete(t *testing.T) {
	const codeOID = "1.3.6.1.4.1.55555.1.0"
	definitions := []modeldefs.ScalarErrorDefinition{{
		Key: "engine-status", OID: codeOID,
		ValueType: modeldefs.ScalarValueString, ClearValues: []string{"", "ready", "0"},
	}}
	healthy := &fakeSession{scalars: map[string]PDU{codeOID: StrPDU(codeOID, "Ready")}}
	active := &fakeSession{scalars: map[string]PDU{codeOID: StrPDU(codeOID, " SC542 - Fuser failure ")}}
	incomplete := &fakeSession{scalars: map[string]PDU{}}
	blankWithoutExplicitClear := &fakeSession{scalars: map[string]PDU{codeOID: StrPDU(codeOID, "")}}

	healthyFaults, healthyComplete := collectScalarErrors(healthy, definitions)
	activeFaults, activeComplete := collectScalarErrors(active, definitions)
	_, incompleteComplete := collectScalarErrors(incomplete, definitions)
	definitions[0].ClearValues = []string{"ready", "0"}
	_, blankComplete := collectScalarErrors(blankWithoutExplicitClear, definitions)

	if !healthyComplete || len(healthyFaults) != 0 {
		t.Fatalf("healthy = %+v, complete %t", healthyFaults, healthyComplete)
	}
	if !activeComplete || len(activeFaults) != 1 || activeFaults[0].Key != "engine-status" ||
		activeFaults[0].Description != "SC542 - Fuser failure" {
		t.Fatalf("active = %+v, complete %t", activeFaults, activeComplete)
	}
	if incompleteComplete {
		t.Fatal("missing configured fault scalar was treated as a healthy complete snapshot")
	}
	if blankComplete {
		t.Fatal("blank fault scalar cleared without an explicit blank clear value")
	}
}

func TestScalarCollectorsRejectDuplicateOrUnexpectedBindings(t *testing.T) {
	requested := []string{"1.3.6.1.4.1.55555.1.0"}
	if validScalarResponse([]PDU{StrPDU(requested[0], "ready"), StrPDU(requested[0], "fault")}, requested) {
		t.Fatal("duplicate scalar bindings were accepted")
	}
	if validScalarResponse([]PDU{StrPDU("1.3.6.1.4.1.55555.2.0", "fault")}, requested) {
		t.Fatal("unexpected scalar binding was accepted")
	}
	if !validScalarResponse([]PDU{StrPDU("."+requested[0], "ready")}, requested) {
		t.Fatal("canonical leading-dot scalar binding was rejected")
	}
}

func TestCollectStatusWithDefinitionUsesCompleteCustomSnapshotWhenStandardGetFails(t *testing.T) {
	const codeOID = "1.3.6.1.4.1.55555.1.0"
	definitions := []modeldefs.ScalarErrorDefinition{{
		Key: "engine-status", OID: codeOID,
		ValueType: modeldefs.ScalarValueString, ClearValues: []string{"ready"},
	}}
	session := &standardStatusErrorSession{fakeSession: fakeSession{scalars: map[string]PDU{
		codeOID: StrPDU(codeOID, "SC542 - Fuser failure"),
	}}}

	status, err := CollectStatusWithDefinitions(session, modeldefs.ErrorStrategyScalarV1, definitions, nil)

	if err != nil {
		t.Fatalf("CollectStatusWithDefinitions(, nil) error = %v", err)
	}
	if status.PrinterStatus != "unknown" || status.ConsoleText != "SC542 - Fuser failure" ||
		status.ConsoleAvailable || !status.VendorErrorsAvailable || len(status.VendorFaults) != 1 ||
		status.VendorFaults[0].Key != "engine-status" {
		t.Fatalf("status = %+v, want independent custom error snapshot", status)
	}
}

func TestCollectStatusWithDefinitionRetainsStandardErrorWhenCustomSnapshotIsIncomplete(t *testing.T) {
	const codeOID = "1.3.6.1.4.1.55555.1.0"
	definitions := []modeldefs.ScalarErrorDefinition{{
		Key: "engine-status", OID: codeOID,
		ValueType: modeldefs.ScalarValueString, ClearValues: []string{"ready"},
	}}
	session := &standardStatusErrorSession{fakeSession: fakeSession{scalars: map[string]PDU{}}}

	_, err := CollectStatusWithDefinitions(session, modeldefs.ErrorStrategyScalarV1, definitions, nil)

	if err == nil {
		t.Fatal("incomplete custom snapshot masked the standard status error")
	}
}

type standardStatusErrorSession struct {
	fakeSession
}

func (s *standardStatusErrorSession) Get(oids []string) ([]PDU, error) {
	if len(oids) == 4 && oids[0] == OIDHrPrinterStatus {
		return nil, errors.New("standard status unavailable")
	}
	return s.fakeSession.Get(oids)
}

func (s *standardStatusErrorSession) Walk(string) ([]PDU, error) {
	return nil, errors.New("standard status tables unavailable")
}
