package generate

import (
	"fmt"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

const acme = "1.3.6.1.4.1.55555"

func acmePrinter(id, sysDescr, notes string, seed int64) *model {
	m := standardPrinter(printer{id: id, manufacturer: "ACME", sysObjectID: acme + ".9", model: sysDescr, firmware: "1.0",
		sysDescr: sysDescr, pages: 50_000 + seed, color: true, seed: seed}, notes)
	return m
}

func definitionModels() []*model {
	scalar := acmePrinter("definition-scalar", "ACME Office 5000",
		"A printer read through a signed model definition with direct values: counters from single and summed values, percent toners, status values with clear words, and a serial value.", 20)
	scalar.definition = &modeldefs.Definition{
		ID: "acme-office-5000", Priority: 100, Manufacturer: "*", SysDescrPattern: `^ACME Office 5000$`,
		SysObjectIDPrefix: acme, CounterStrategy: modeldefs.CounterStrategyScalarV1,
		TonerStrategy: modeldefs.TonerStrategyScalarV1, ErrorStrategy: modeldefs.ErrorStrategyScalarV1,
		SerialOIDs: []string{acme + ".1.1.0", acme + ".1.2.0"},
		ScalarCounter: &modeldefs.ScalarCounterDefinition{Metrics: []modeldefs.ScalarCounterMetric{
			{Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst, ValueType: modeldefs.ScalarValueInteger, OIDs: []string{acme + ".2.9.0", acme + ".2.1.0"}},
			{Metric: "mono", Aggregation: modeldefs.ScalarAggregationSum, ValueType: modeldefs.ScalarValueDecimalString, OIDs: []string{acme + ".2.2.0", acme + ".2.3.0"}},
			{Metric: "color", Aggregation: modeldefs.ScalarAggregationFirst, ValueType: modeldefs.ScalarValueInteger, OIDs: []string{acme + ".2.4.0"}},
			{Metric: "scan", Aggregation: modeldefs.ScalarAggregationSum, ValueType: modeldefs.ScalarValueInteger, OIDs: []string{acme + ".2.5.0", acme + ".2.6.0"}},
		}},
		ScalarToners: []modeldefs.ScalarTonerDefinition{
			{OID: acme + ".3.1.0", Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger},
			{OID: acme + ".3.2.0", Name: "Cyan Toner", Color: "cyan", ValueType: modeldefs.ScalarValueDecimalString},
			{OID: acme + ".3.3.0", Name: "Magenta Toner", Color: "magenta", ValueType: modeldefs.ScalarValueInteger},
			{OID: acme + ".3.4.0", Name: "Yellow Toner", Color: "yellow", ValueType: modeldefs.ScalarValueInteger},
		},
		ScalarErrors: []modeldefs.ScalarErrorDefinition{
			{Key: "engine-status", OID: acme + ".4.1.0", ValueType: modeldefs.ScalarValueString, ClearValues: []string{"ready", "0", ""}},
			{Key: "door", OID: acme + ".4.2.0", ValueType: modeldefs.ScalarValueInteger, ClearValues: []string{"0"}},
			{Key: "tray", OID: acme + ".4.3.0", ValueType: modeldefs.ScalarValueString, ClearValues: []string{"ok"}},
		},
	}
	scalar.text(acme+".1.2.0", scalar.device.Serial)
	scalar.integer(acme+".2.1.0", 50_020).text(acme+".2.2.0", "30000").text(acme+".2.3.0", " 20 ")
	scalar.integer(acme+".2.4.0", 20_000).integer(acme+".2.5.0", 700).integer(acme+".2.6.0", 300)
	scalar.integer(acme+".3.1.0", 55).text(acme+".3.2.0", "12").integer(acme+".3.3.0", -2).integer(acme+".3.4.0", 140)
	scalar.text(acme+".4.1.0", "SC123 Service required").integer(acme+".4.2.0", 4).text(acme+".4.3.0", "OK")

	missing := scalar.variant("definition-scalar-incomplete", "The direct-value definition when one of the summed values is missing and the status values do not answer: the summed counters are dropped.")
	missing.without(acme+".2.3.0", acme+".2.6.0", acme+".4", acme+".1.2.0")
	missing.text(acme+".1.1.0", "")

	ratio := acmePrinter("definition-toner-ratio", "ACME Office 6000",
		"A black-and-white printer read through a model definition whose toner levels are a level and a capacity, and whose single counter is the black count.", 21)
	ratio.without("1.3.6.1.2.1.43.11.1.1", "1.3.6.1.2.1.43.12", "1.3.6.1.2.1.43.10.2.1.6").colorants("black").integer("1.3.6.1.2.1.43.10.2.1.6.1.1", 1)
	ratio.definition = &modeldefs.Definition{
		ID: "acme-office-6000", Priority: 100, Manufacturer: "*", ModelPattern: `^ACME Office 6000$`,
		SysObjectIDPrefix: acme, CounterStrategy: modeldefs.CounterStrategyScalarV1, TotalIsMono: true,
		TonerStrategy: modeldefs.TonerStrategyScalarV2, ErrorStrategy: "builtin:standard",
		ScalarCounter: &modeldefs.ScalarCounterDefinition{Metrics: []modeldefs.ScalarCounterMetric{
			{Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst, ValueType: modeldefs.ScalarValueInteger, OIDs: []string{acme + ".6.1.0"}},
		}},
		ScalarToners: []modeldefs.ScalarTonerDefinition{
			{Mode: modeldefs.ScalarTonerModeRatio, LevelOID: acme + ".7.1.0", CapacityOID: acme + ".7.2.0", Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger},
		},
	}
	ratio.integer(acme+".6.1.0", 51_021).integer(acme+".7.1.0", 1_850).integer(acme+".7.2.0", 6_000)

	indexed := acmePrinter("definition-indexed", "ACME Office 7000",
		"A printer read through a model definition with tables: counter rows picked by number, toner rows picked by name, and active error rows proven by a status value.", 22)
	indexed.definition = &modeldefs.Definition{
		ID: "acme-office-7000", Priority: 100, Manufacturer: "*", SysDescrPattern: `^ACME Office 7000$`,
		SysObjectIDPrefix: acme, CounterStrategy: modeldefs.CounterStrategyIndexedV1,
		TonerStrategy: modeldefs.TonerStrategyIndexedV1, ErrorStrategy: modeldefs.ErrorStrategyIndexedV1,
		IndexedCounter: &modeldefs.IndexedCounterDefinition{
			SelectorOID: acme + ".10.1.2", SelectorType: modeldefs.IndexedSelectorInteger,
			ValueOID: acme + ".10.1.3", ValueType: modeldefs.ScalarValueInteger,
			Metrics: []modeldefs.IndexedCounterMetric{
				{Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"1"}},
				{Metric: "mono", Aggregation: modeldefs.ScalarAggregationSum, Selectors: []string{"2", "3"}},
				{Metric: "color", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"4"}},
				{Metric: "scan", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"9", "5"}},
			},
		},
		IndexedToner: &modeldefs.IndexedTonerDefinition{
			SelectorOID: acme + ".11.1.2", SelectorType: modeldefs.IndexedSelectorString,
			LevelOID: acme + ".11.1.3", CapacityOID: acme + ".11.1.4", ValueType: modeldefs.ScalarValueInteger,
			Toners: []modeldefs.IndexedTonerEntry{
				{Selector: "black", Mode: modeldefs.ScalarTonerModePercent, Name: "Black Toner", Color: "black"},
				{Selector: "cyan", Mode: modeldefs.ScalarTonerModeRatio, Name: "Cyan Toner", Color: "cyan"},
				{Selector: "magenta", Mode: modeldefs.ScalarTonerModeRatio, Name: "Magenta Toner", Color: "magenta"},
				{Selector: "yellow", Mode: modeldefs.ScalarTonerModePercent, Name: "Yellow Toner", Color: "yellow"},
			},
		},
		IndexedError: &modeldefs.IndexedErrorDefinition{
			DescriptionOID: acme + ".12.1.2", ValueType: modeldefs.ScalarValueString, KeyPrefix: "active",
			ProofOID: acme + ".12.2.0", ProofValueType: modeldefs.ScalarValueInteger,
		},
	}
	for i, row := range [][2]int64{{1, 52_022}, {2, 20_000}, {3, 10_000}, {4, 22_022}, {5, 900}} {
		n := fmt.Sprint(i + 1)
		indexed.integer(acme+".10.1.2."+n, row[0]).integer(acme+".10.1.3."+n, row[1])
	}
	for i, row := range []struct {
		name            string
		level, capacity int64
	}{{"BLACK", 70, 100}, {"Cyan", 1_530, 6_000}, {"magenta", 0, 6_000}, {" Yellow ", 33, 100}} {
		n := fmt.Sprint(i + 1)
		indexed.text(acme+".11.1.2."+n, row.name).integer(acme+".11.1.3."+n, row.level).integer(acme+".11.1.4."+n, row.capacity)
	}
	indexed.text(acme+".12.1.2.3", "Paper jam in tray 2").text(acme+".12.1.2.7", "Front cover open").integer(acme+".12.2.0", 2)

	broken := indexed.variant("definition-indexed-mismatch", "The table definition when the counter table has a row without a value and the error proof is negative: counters and table errors are withheld.")
	broken.without(acme+".10.1.3.5").integer(acme+".12.2.0", -1)

	codes := indexed.variant("definition-indexed-codes", "The table definition reading its active errors as numeric codes, on a printer with no console text.")
	definition := *indexed.definition
	codeTable := *definition.IndexedError
	codeTable.ValueType = modeldefs.ScalarValueInteger
	definition.IndexedError = &codeTable
	codes.definition = &definition
	codes.without(acme+".12.1.2", "1.3.6.1.2.1.43.16").integer(acme+".12.1.2.3", 1_204).integer(acme+".12.1.2.9", 30_001)

	return []*model{scalar, missing, ratio, indexed, broken, codes}
}
