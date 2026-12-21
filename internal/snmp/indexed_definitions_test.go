package snmp

import (
	"errors"
	"math"
	"strconv"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

const (
	testSelectorColumn = "1.3.6.1.4.1.55555.7.1.2"
	testValueColumn    = "1.3.6.1.4.1.55555.7.1.3"
)

func TestCollectIndexedCountersJoinsRowsAndUsesBoundedAggregations(t *testing.T) {
	definition := &modeldefs.IndexedCounterDefinition{
		SelectorOID: testSelectorColumn, SelectorType: modeldefs.IndexedSelectorInteger,
		ValueOID: testValueColumn, ValueType: modeldefs.ScalarValueInteger,
		Metrics: []modeldefs.IndexedCounterMetric{
			{Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"99", "1"}},
			{Metric: "mono", Aggregation: modeldefs.ScalarAggregationSum, Selectors: []string{"10", "11"}},
			{Metric: "color", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"20"}},
		},
	}
	session := &fakeSession{walks: map[string][]PDU{
		testSelectorColumn: {
			IntPDU(testSelectorColumn+".4.1", 1), IntPDU(testSelectorColumn+".4.2", 10),
			IntPDU(testSelectorColumn+".4.3", 11), IntPDU(testSelectorColumn+".4.4", 20),
		},
		testValueColumn: {
			IntPDU(testValueColumn+".4.1", 150), IntPDU(testValueColumn+".4.2", 40),
			IntPDU(testValueColumn+".4.3", 60), IntPDU(testValueColumn+".4.4", 50),
		},
	}}

	counters, supported := CollectVendorCountersWithDefinitions(
		session, "ACME", modeldefs.CounterStrategyIndexedV1, nil, definition,
	)

	if !supported || counters.Total == nil || *counters.Total != 150 || counters.Mono == nil || *counters.Mono != 100 ||
		counters.Color == nil || *counters.Color != 50 {
		t.Fatalf("CollectVendorCountersWithDefinitions() = %+v, %t", counters, supported)
	}
}

func TestCollectIndexedCountersMatchesTrimmedFoldedLabels(t *testing.T) {
	definition := &modeldefs.IndexedCounterDefinition{
		SelectorOID: testSelectorColumn, SelectorType: modeldefs.IndexedSelectorString,
		ValueOID: testValueColumn, ValueType: modeldefs.ScalarValueDecimalString,
		Metrics: []modeldefs.IndexedCounterMetric{{
			Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"Device Total"},
		}},
	}
	session := &fakeSession{walks: map[string][]PDU{
		testSelectorColumn: {StrPDU(testSelectorColumn+".1", "  DEVICE TOTAL  ")},
		testValueColumn:    {StrPDU(testValueColumn+".1", "12345")},
	}}

	counters := collectIndexedCounters(session, definition)

	if counters.Total == nil || *counters.Total != 12345 {
		t.Fatalf("collectIndexedCounters() = %+v", counters)
	}
}

func TestCollectIndexedCountersRejectsStructuralAmbiguity(t *testing.T) {
	definition := &modeldefs.IndexedCounterDefinition{
		SelectorOID: testSelectorColumn, SelectorType: modeldefs.IndexedSelectorInteger,
		ValueOID: testValueColumn, ValueType: modeldefs.ScalarValueInteger,
		Metrics: []modeldefs.IndexedCounterMetric{{
			Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"1"},
		}},
	}
	tests := []struct {
		name  string
		walks map[string][]PDU
	}{
		{name: "missing joined value", walks: map[string][]PDU{
			testSelectorColumn: {IntPDU(testSelectorColumn+".1", 1)}, testValueColumn: nil,
		}},
		{name: "wrong value syntax", walks: map[string][]PDU{
			testSelectorColumn: {IntPDU(testSelectorColumn+".1", 1)},
			testValueColumn:    {StrPDU(testValueColumn+".1", "not-a-number")},
		}},
		{name: "negative value", walks: map[string][]PDU{
			testSelectorColumn: {IntPDU(testSelectorColumn+".1", 1)},
			testValueColumn:    {IntPDU(testValueColumn+".1", -1)},
		}},
		{name: "duplicate selected label", walks: map[string][]PDU{
			testSelectorColumn: {IntPDU(testSelectorColumn+".1", 1), IntPDU(testSelectorColumn+".2", 1)},
			testValueColumn:    {IntPDU(testValueColumn+".1", 10), IntPDU(testValueColumn+".2", 20)},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			counters := collectIndexedCounters(&fakeSession{walks: test.walks}, definition)
			if counters.Total != nil || counters.Mono != nil || counters.Color != nil || counters.Scan != nil {
				t.Fatalf("collectIndexedCounters() = %+v, want no accepted reading", counters)
			}
		})
	}
}

func TestCollectIndexedCountersRejectsIncompleteWalkAndOverflow(t *testing.T) {
	definition := &modeldefs.IndexedCounterDefinition{
		SelectorOID: testSelectorColumn, SelectorType: modeldefs.IndexedSelectorInteger,
		ValueOID: testValueColumn, ValueType: modeldefs.ScalarValueInteger,
		Metrics: []modeldefs.IndexedCounterMetric{{
			Metric: "total", Aggregation: modeldefs.ScalarAggregationSum, Selectors: []string{"1", "2"},
		}},
	}
	overflow := &fakeSession{walks: map[string][]PDU{
		testSelectorColumn: {IntPDU(testSelectorColumn+".1", 1), IntPDU(testSelectorColumn+".2", 2)},
		testValueColumn:    {IntPDU(testValueColumn+".1", math.MaxInt64), IntPDU(testValueColumn+".2", 1)},
	}}
	if counters := collectIndexedCounters(overflow, definition); counters.Total != nil {
		t.Fatalf("overflow accepted: %+v", counters)
	}

	incomplete := &indexedWalkSession{
		responses: map[string][]PDU{
			testSelectorColumn: {IntPDU(testSelectorColumn+".1", 1)},
			testValueColumn:    {IntPDU(testValueColumn+".1", 10)},
		},
		errors: map[string]error{testValueColumn: ErrWalkLimit},
	}
	if counters := collectIndexedCounters(incomplete, definition); counters.Total != nil {
		t.Fatalf("incomplete walk accepted: %+v", counters)
	}
}

func TestCollectIndexedTonersMapsFixedCartridgeIdentity(t *testing.T) {
	definition := &modeldefs.IndexedTonerDefinition{
		SelectorOID: testSelectorColumn, SelectorType: modeldefs.IndexedSelectorString,
		LevelOID: testValueColumn, ValueType: modeldefs.ScalarValueInteger,
		Toners: []modeldefs.IndexedTonerEntry{{
			Selector: "Black Cartridge", Mode: modeldefs.ScalarTonerModePercent,
			Name: "Black Toner", Color: "black",
		}},
	}
	session := &fakeSession{walks: map[string][]PDU{
		testSelectorColumn: {StrPDU(testSelectorColumn+".7", "BLACK CARTRIDGE")},
		testValueColumn:    {IntPDU(testValueColumn+".7", 63)},
	}}

	supplies, complete := collectIndexedToners(session, definition)

	if !complete || len(supplies) != 1 || supplies[0].Description != "Black Toner" ||
		supplies[0].Color != "black" || supplies[0].Pct == nil || *supplies[0].Pct != 63 {
		t.Fatalf("collectIndexedToners() = %+v, %t", supplies, complete)
	}
}

func TestCollectIndexedTonersRequiresCompleteExactRatioSet(t *testing.T) {
	const capacityColumn = "1.3.6.1.4.1.55555.7.1.4"
	definition := &modeldefs.IndexedTonerDefinition{
		SelectorOID: testSelectorColumn, SelectorType: modeldefs.IndexedSelectorInteger,
		LevelOID: testValueColumn, CapacityOID: capacityColumn, ValueType: modeldefs.ScalarValueInteger,
		Toners: []modeldefs.IndexedTonerEntry{
			{Selector: "1", Mode: modeldefs.ScalarTonerModeRatio, Name: "Black Toner", Color: "black"},
			{Selector: "2", Mode: modeldefs.ScalarTonerModeRatio, Name: "Cyan Toner", Color: "cyan"},
			{Selector: "3", Mode: modeldefs.ScalarTonerModeRatio, Name: "Magenta Toner", Color: "magenta"},
			{Selector: "4", Mode: modeldefs.ScalarTonerModeRatio, Name: "Yellow Toner", Color: "yellow"},
		},
	}
	session := &fakeSession{walks: map[string][]PDU{
		testSelectorColumn: {
			IntPDU(testSelectorColumn+".1", 1), IntPDU(testSelectorColumn+".2", 2),
			IntPDU(testSelectorColumn+".3", 3), IntPDU(testSelectorColumn+".4", 4),
		},
		testValueColumn: {
			IntPDU(testValueColumn+".1", 80), IntPDU(testValueColumn+".2", 60),
			IntPDU(testValueColumn+".3", 40), IntPDU(testValueColumn+".4", 20),
		},
		capacityColumn: {
			IntPDU(capacityColumn+".1", 100), IntPDU(capacityColumn+".2", 100),
			IntPDU(capacityColumn+".3", 100), IntPDU(capacityColumn+".4", 100),
		},
	}}

	supplies, complete := collectIndexedToners(session, definition)

	if !complete || len(supplies) != 4 || supplies[2].Pct == nil || *supplies[2].Pct != 40 ||
		supplies[2].LevelRaw == nil || supplies[2].MaxCapacity == nil {
		t.Fatalf("collectIndexedToners() = %+v, %t", supplies, complete)
	}
	session.walks[capacityColumn] = session.walks[capacityColumn][:3]
	if partial, partialComplete := collectIndexedToners(session, definition); partialComplete || len(partial) != 0 {
		t.Fatalf("partial capacity column accepted: %+v, %t", partial, partialComplete)
	}
}

func TestCollectIndexedTonersRejectsDuplicateOrPartialRows(t *testing.T) {
	definition := &modeldefs.IndexedTonerDefinition{
		SelectorOID: testSelectorColumn, SelectorType: modeldefs.IndexedSelectorInteger,
		LevelOID: testValueColumn, ValueType: modeldefs.ScalarValueInteger,
		Toners: []modeldefs.IndexedTonerEntry{{
			Selector: "1", Mode: modeldefs.ScalarTonerModePercent, Name: "Black Toner", Color: "black",
		}},
	}
	tests := []map[string][]PDU{
		{
			testSelectorColumn: {IntPDU(testSelectorColumn+".1", 1), IntPDU(testSelectorColumn+".2", 1)},
			testValueColumn:    {IntPDU(testValueColumn+".1", 80), IntPDU(testValueColumn+".2", 70)},
		},
		{
			testSelectorColumn: {IntPDU(testSelectorColumn+".1", 1)},
			testValueColumn:    nil,
		},
		{
			testSelectorColumn: {IntPDU(testSelectorColumn+".1", 1)},
			testValueColumn:    {IntPDU(testValueColumn+".1", 101)},
		},
	}
	for index, walks := range tests {
		if supplies, complete := collectIndexedToners(&fakeSession{walks: walks}, definition); complete || len(supplies) != 0 {
			t.Fatalf("case %d collectIndexedToners() = %+v, %t", index, supplies, complete)
		}
	}
}

func TestCollectIndexedErrorsUsesStableRowSuffixAndCompleteEmptyClear(t *testing.T) {
	const descriptionColumn = "1.3.6.1.4.1.55555.9.1.3"
	const proofOID = "1.3.6.1.4.1.55555.9.1.1.0"
	definition := &modeldefs.IndexedErrorDefinition{
		DescriptionOID: descriptionColumn, ValueType: modeldefs.ScalarValueString, KeyPrefix: "engine",
		ProofOID: proofOID, ProofValueType: modeldefs.ScalarValueInteger,
	}
	session := &fakeSession{scalars: map[string]PDU{proofOID: IntPDU(proofOID, 1)}, walks: map[string][]PDU{
		descriptionColumn: {
			StrPDU(descriptionColumn+".4.17", "SC542 Fuser failure"),
			StrPDU(descriptionColumn+".4.18", "Motor failure"),
		},
	}}

	faults, complete := collectIndexedErrors(session, definition)

	if !complete || len(faults) != 2 || faults[0].Key != "engine.4.17" ||
		faults[0].Description != "SC542 Fuser failure" {
		t.Fatalf("collectIndexedErrors() = %+v, %t", faults, complete)
	}
	session.walks[descriptionColumn] = nil
	faults, complete = collectIndexedErrors(session, definition)
	if !complete || len(faults) != 0 {
		t.Fatalf("complete empty table = %+v, %t; want authoritative clear", faults, complete)
	}
	delete(session.scalars, proofOID)
	if faults, complete = collectIndexedErrors(session, definition); complete || len(faults) != 0 {
		t.Fatalf("empty table without support proof = %+v, %t; must be incomplete", faults, complete)
	}
}

func TestCollectIndexedErrorsRejectsInvalidOrOversizedActiveTable(t *testing.T) {
	const descriptionColumn = "1.3.6.1.4.1.55555.9.1.3"
	const proofOID = "1.3.6.1.4.1.55555.9.1.1.0"
	definition := &modeldefs.IndexedErrorDefinition{
		DescriptionOID: descriptionColumn, ValueType: modeldefs.ScalarValueString, KeyPrefix: "engine",
		ProofOID: proofOID, ProofValueType: modeldefs.ScalarValueInteger,
	}
	invalid := &fakeSession{scalars: map[string]PDU{proofOID: IntPDU(proofOID, 1)}, walks: map[string][]PDU{
		descriptionColumn: {StrPDU(descriptionColumn+".bad", "SC542")},
	}}
	if faults, complete := collectIndexedErrors(invalid, definition); complete || len(faults) != 0 {
		t.Fatalf("invalid index accepted: %+v, %t", faults, complete)
	}

	rows := make([]PDU, 0, maxIndexedErrorRows+1)
	for index := 0; index <= maxIndexedErrorRows; index++ {
		rows = append(rows, StrPDU(descriptionColumn+".1."+strconv.Itoa(index+1), "Fault"))
	}
	oversized := &fakeSession{
		scalars: map[string]PDU{proofOID: IntPDU(proofOID, 1)}, walks: map[string][]PDU{descriptionColumn: rows},
	}
	if faults, complete := collectIndexedErrors(oversized, definition); complete || len(faults) != 0 {
		t.Fatalf("oversized table accepted: %+v, %t", faults, complete)
	}
}

func TestCollectStatusWithIndexedErrorsCanStandAlone(t *testing.T) {
	const descriptionColumn = "1.3.6.1.4.1.55555.9.1.3"
	const proofOID = "1.3.6.1.4.1.55555.9.1.1.0"
	definition := &modeldefs.IndexedErrorDefinition{
		DescriptionOID: descriptionColumn, ValueType: modeldefs.ScalarValueInteger, KeyPrefix: "fault",
		ProofOID: proofOID, ProofValueType: modeldefs.ScalarValueInteger,
	}
	session := &indexedStatusSession{descriptionOID: descriptionColumn, proofOID: proofOID}

	status, err := CollectStatusWithDefinitions(session, modeldefs.ErrorStrategyIndexedV1, nil, definition)

	if err != nil || status.PrinterStatus != "unknown" || !status.VendorErrorsAvailable ||
		len(status.VendorFaults) != 1 || status.VendorFaults[0].Key != "fault.7" ||
		status.VendorFaults[0].Description != "542" {
		t.Fatalf("CollectStatusWithDefinitions() = %+v, %v", status, err)
	}
}

type indexedWalkSession struct {
	responses map[string][]PDU
	errors    map[string]error
}

func (session *indexedWalkSession) Get([]string) ([]PDU, error) {
	return nil, errors.New("unexpected GET")
}
func (session *indexedWalkSession) Walk(root string) ([]PDU, error) {
	return session.responses[root], session.errors[root]
}
func (session *indexedWalkSession) Close() error { return nil }

type indexedStatusSession struct {
	descriptionOID string
	proofOID       string
}

func (session *indexedStatusSession) Get(oids []string) ([]PDU, error) {
	if len(oids) == 1 && oids[0] == session.proofOID {
		return []PDU{IntPDU(session.proofOID, 1)}, nil
	}
	return nil, errors.New("standard status unavailable")
}
func (session *indexedStatusSession) Walk(root string) ([]PDU, error) {
	if root == session.descriptionOID {
		return []PDU{IntPDU(root+".7", 542)}, nil
	}
	return nil, errors.New("standard table unavailable")
}
func (session *indexedStatusSession) Close() error { return nil }
