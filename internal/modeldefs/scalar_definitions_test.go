package modeldefs_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

func TestVerifyAcceptsBoundedScalarCollectorsAndResolveReturnsDefensiveCopies(t *testing.T) {
	root, privateKeys := testTrustRoot(t, 2, 2)
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	bundle := testBundle(now, 1)
	bundle.Definitions = []modeldefs.Definition{validScalarDefinition()}
	verified, err := modeldefs.Verify(signBundle(t, bundle, privateKeys, "key-1", "key-2"), root, now)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	identity := modeldefs.Identity{
		Manufacturer: "ACME", Model: "Office 5000", SysObjectID: "1.3.6.1.4.1.55555.9", SysDescr: "Office 5000",
	}

	selection, matched, err := verified.Resolve(identity)
	if err != nil || !matched {
		t.Fatalf("Resolve() = %+v, %t, %v", selection, matched, err)
	}
	selection.SerialOIDs[0] = "changed"
	selection.ScalarCounter.Metrics[0].OIDs[0] = "changed"
	selection.ScalarToners[0].Name = "changed"
	selection.ScalarErrors[0].ClearValues[0] = "changed"
	second, secondMatched, secondErr := verified.Resolve(identity)

	if secondErr != nil || !secondMatched {
		t.Fatalf("second Resolve() = %+v, %t, %v", second, secondMatched, secondErr)
	}
	if second.CounterStrategy != modeldefs.CounterStrategyScalarV1 || second.TonerStrategy != modeldefs.TonerStrategyScalarV1 ||
		second.ErrorStrategy != modeldefs.ErrorStrategyScalarV1 {
		t.Fatalf("strategies = %q, %q, %q", second.CounterStrategy, second.TonerStrategy, second.ErrorStrategy)
	}
	if second.SerialOIDs[0] == "changed" || second.ScalarCounter.Metrics[0].OIDs[0] == "changed" ||
		second.ScalarToners[0].Name == "changed" ||
		second.ScalarErrors[0].ClearValues[0] == "changed" {
		t.Fatal("Resolve() exposed mutable bundle-backed slices")
	}
}

func TestVerifyRejectsUnsafeScalarDefinitions(t *testing.T) {
	root, privateKeys := testTrustRoot(t, 2, 2)
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name   string
		mutate func(*modeldefs.Definition)
		want   string
	}{
		{name: "missing anchored matcher", mutate: func(definition *modeldefs.Definition) {
			definition.ModelPattern = "Office"
		}, want: "anchored"},
		{name: "standard branch oid", mutate: func(definition *modeldefs.Definition) {
			definition.ScalarCounter.Metrics[0].OIDs[0] = "1.3.6.1.2.1.43.10.2.1.4.1.1"
		}, want: "private enterprise"},
		{name: "standard branch serial oid", mutate: func(definition *modeldefs.Definition) {
			definition.SerialOIDs[0] = "1.3.6.1.2.1.43.5.1.1.17.1"
		}, want: "private enterprise"},
		{name: "sum with one component", mutate: func(definition *modeldefs.Definition) {
			definition.ScalarCounter.Metrics[0].Aggregation = modeldefs.ScalarAggregationSum
		}, want: "at least two"},
		{name: "missing fault clear sentinel", mutate: func(definition *modeldefs.Definition) {
			definition.ScalarErrors[0].ClearValues = nil
		}, want: "clear_values"},
		{name: "invalid fault key", mutate: func(definition *modeldefs.Definition) {
			definition.ScalarErrors[0].Key = "Invalid Key"
		}, want: ".key"},
		{name: "custom fields on builtin strategy", mutate: func(definition *modeldefs.Definition) {
			definition.TonerStrategy = "builtin:standard"
		}, want: "scalar_toners require"},
		{name: "duplicate toner color", mutate: func(definition *modeldefs.Definition) {
			definition.ScalarToners = append(definition.ScalarToners, modeldefs.ScalarTonerDefinition{
				OID: "1.3.6.1.4.1.55555.3.1", Name: "Second Black Toner", Color: "black",
				ValueType: modeldefs.ScalarValueInteger,
			})
		}, want: "duplicate color"},
		{name: "partial chromatic toner set", mutate: func(definition *modeldefs.Definition) {
			definition.ScalarToners = append(definition.ScalarToners, modeldefs.ScalarTonerDefinition{
				OID: "1.3.6.1.4.1.55555.3.1", Name: "Cyan Toner", Color: "cyan",
				ValueType: modeldefs.ScalarValueInteger,
			})
		}, want: "complete black/cyan/magenta/yellow"},
		{name: "monochrome assertion with chromatic toner set", mutate: func(definition *modeldefs.Definition) {
			definition.TotalIsMono = true
			for index, color := range []string{"cyan", "magenta", "yellow"} {
				definition.ScalarToners = append(definition.ScalarToners, modeldefs.ScalarTonerDefinition{
					OID:  fmt.Sprintf("1.3.6.1.4.1.55555.3.%d", index+1),
					Name: strings.ToUpper(color[:1]) + color[1:] + " Toner", Color: color,
					ValueType: modeldefs.ScalarValueInteger,
				})
			}
		}, want: "total_is_mono contradicts chromatic scalar toner"},
		{name: "more than 32 custom oids", mutate: func(definition *modeldefs.Definition) {
			definition.SerialOIDs = []string{
				"1.3.6.1.4.1.55555.90", "1.3.6.1.4.1.55555.91", "1.3.6.1.4.1.55555.92", "1.3.6.1.4.1.55555.93",
			}
			definition.ScalarCounter.Metrics = nil
			for metricIndex, metric := range []string{"total", "mono", "color", "scan"} {
				entry := modeldefs.ScalarCounterMetric{
					Metric: metric, Aggregation: modeldefs.ScalarAggregationFirst, ValueType: modeldefs.ScalarValueInteger,
				}
				for oidIndex := 0; oidIndex < 8; oidIndex++ {
					entry.OIDs = append(entry.OIDs, "1.3.6.1.4.1.55555."+string(rune('1'+metricIndex))+string(rune('1'+oidIndex)))
				}
				definition.ScalarCounter.Metrics = append(definition.ScalarCounter.Metrics, entry)
			}
		}, want: "exceed 32"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bundle := testBundle(now, 1)
			definition := validScalarDefinition()
			test.mutate(&definition)
			bundle.Definitions = []modeldefs.Definition{definition}

			_, err := modeldefs.Verify(signBundle(t, bundle, privateKeys, "key-1", "key-2"), root, now)

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Verify() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestValidateDefinitionAllowsCustomSerialWithCompiledCollectors(t *testing.T) {
	definition := modeldefs.Definition{
		ID: "acme-standard-counter", Priority: 100, Manufacturer: "ACME",
		ModelPattern: `^Office 4000$`, SysObjectIDPrefix: "1.3.6.1.4.1.55555",
		CounterStrategy: "builtin:standard", TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
		SerialOIDs: []string{"1.3.6.1.4.1.55555.1.0"},
	}

	if err := modeldefs.ValidateDefinition(definition); err != nil {
		t.Fatalf("ValidateDefinition() error = %v", err)
	}
}

func TestValidateDefinitionAllowsNarrowCertifiedMonoTotalAndPropagatesIt(t *testing.T) {
	definition := modeldefs.Definition{
		ID: "acme-mono", Priority: 100, Manufacturer: "ACME", ModelPattern: `^Mono 4000$`,
		SysObjectIDPrefix: "1.3.6.1.4.1.55555", CounterStrategy: "builtin:standard", TotalIsMono: true,
		TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
	}

	selection, matched, err := modeldefs.ResolveDefinition(definition, modeldefs.Identity{
		Manufacturer: "ACME", Model: "Mono 4000", SysObjectID: "1.3.6.1.4.1.55555.9",
	})

	if err != nil || !matched || !selection.TotalIsMono {
		t.Fatalf("ResolveDefinition() = %+v, %t, %v", selection, matched, err)
	}
}

func TestValidateDefinitionRejectsBroadOrUnbackedMonoTotalAssertions(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*modeldefs.Definition)
		want   string
	}{
		{name: "missing sysObjectID", mutate: func(definition *modeldefs.Definition) {
			definition.SysObjectIDPrefix = ""
		}, want: "sys_object_id_prefix"},
		{name: "unanchored model", mutate: func(definition *modeldefs.Definition) {
			definition.ModelPattern = "Mono"
		}, want: "anchored"},
		{name: "scalar rule without total", mutate: func(definition *modeldefs.Definition) {
			definition.CounterStrategy = modeldefs.CounterStrategyScalarV1
			definition.ScalarCounter = &modeldefs.ScalarCounterDefinition{Metrics: []modeldefs.ScalarCounterMetric{{
				Metric: "mono", Aggregation: modeldefs.ScalarAggregationFirst,
				ValueType: modeldefs.ScalarValueInteger, OIDs: []string{"1.3.6.1.4.1.55555.2.1"},
			}}}
		}, want: "requires a total metric"},
		{name: "scalar mono assertion with color metric", mutate: func(definition *modeldefs.Definition) {
			definition.CounterStrategy = modeldefs.CounterStrategyScalarV1
			definition.ScalarCounter = &modeldefs.ScalarCounterDefinition{Metrics: []modeldefs.ScalarCounterMetric{
				{Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst,
					ValueType: modeldefs.ScalarValueInteger, OIDs: []string{"1.3.6.1.4.1.55555.2.1"}},
				{Metric: "color", Aggregation: modeldefs.ScalarAggregationFirst,
					ValueType: modeldefs.ScalarValueInteger, OIDs: []string{"1.3.6.1.4.1.55555.2.2"}},
			}}
		}, want: "contradicts a scalar color metric"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			definition := modeldefs.Definition{
				ID: "acme-mono", Priority: 100, Manufacturer: "ACME", ModelPattern: `^Mono 4000$`,
				SysObjectIDPrefix: "1.3.6.1.4.1.55555", CounterStrategy: "builtin:standard", TotalIsMono: true,
				TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
			}
			test.mutate(&definition)
			if err := modeldefs.ValidateDefinition(definition); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateDefinition() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestValidateDefinitionSupportsBoundedRatioTonerV2(t *testing.T) {
	definition := validScalarDefinition()
	definition.TonerStrategy = modeldefs.TonerStrategyScalarV2
	definition.ScalarToners = []modeldefs.ScalarTonerDefinition{{
		Mode: modeldefs.ScalarTonerModeRatio, LevelOID: "1.3.6.1.4.1.55555.3.1",
		CapacityOID: "1.3.6.1.4.1.55555.3.2", Name: "Black Toner", Color: "black",
		ValueType: modeldefs.ScalarValueInteger,
	}}

	if err := modeldefs.ValidateDefinition(definition); err != nil {
		t.Fatalf("ValidateDefinition() error = %v", err)
	}
}

func TestValidateDefinitionSupportsDirectPercentTonerV2(t *testing.T) {
	definition := validScalarDefinition()
	definition.TonerStrategy = modeldefs.TonerStrategyScalarV2
	definition.ScalarToners = []modeldefs.ScalarTonerDefinition{{
		Mode: modeldefs.ScalarTonerModePercent, OID: "1.3.6.1.4.1.55555.3.1",
		Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueDecimalString,
	}}

	if err := modeldefs.ValidateDefinition(definition); err != nil {
		t.Fatalf("ValidateDefinition() error = %v", err)
	}
}

func TestValidateDefinitionRejectsUnsafeRatioTonerV2(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*modeldefs.ScalarTonerDefinition)
		want   string
	}{
		{name: "missing capacity", mutate: func(toner *modeldefs.ScalarTonerDefinition) {
			toner.CapacityOID = ""
		}, want: "capacity_oid"},
		{name: "same source", mutate: func(toner *modeldefs.ScalarTonerDefinition) {
			toner.CapacityOID = toner.LevelOID
		}, want: "must differ"},
		{name: "mixed direct and ratio", mutate: func(toner *modeldefs.ScalarTonerDefinition) {
			toner.OID = "1.3.6.1.4.1.55555.3.3"
		}, want: "does not permit oid"},
		{name: "standard branch", mutate: func(toner *modeldefs.ScalarTonerDefinition) {
			toner.LevelOID = "1.3.6.1.2.1.43.11.1.1.9.1.1"
		}, want: "private enterprise"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			definition := validScalarDefinition()
			definition.TonerStrategy = modeldefs.TonerStrategyScalarV2
			toner := modeldefs.ScalarTonerDefinition{
				Mode: modeldefs.ScalarTonerModeRatio, LevelOID: "1.3.6.1.4.1.55555.3.1",
				CapacityOID: "1.3.6.1.4.1.55555.3.2", Name: "Black Toner", Color: "black",
				ValueType: modeldefs.ScalarValueInteger,
			}
			test.mutate(&toner)
			definition.ScalarToners = []modeldefs.ScalarTonerDefinition{toner}

			err := modeldefs.ValidateDefinition(definition)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateDefinition() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestValidateDefinitionRequiresAnchoredIdentityForRatioTonerV2(t *testing.T) {
	definition := validScalarDefinition()
	definition.TonerStrategy = modeldefs.TonerStrategyScalarV2
	definition.ModelPattern = "Office"
	definition.ScalarToners = []modeldefs.ScalarTonerDefinition{{
		Mode: modeldefs.ScalarTonerModeRatio, LevelOID: "1.3.6.1.4.1.55555.3.1",
		CapacityOID: "1.3.6.1.4.1.55555.3.2", Name: "Black Toner", Color: "black",
		ValueType: modeldefs.ScalarValueInteger,
	}}

	err := modeldefs.ValidateDefinition(definition)
	if err == nil || !strings.Contains(err.Error(), "anchored") {
		t.Fatalf("ValidateDefinition() error = %v, want anchored identity rejection", err)
	}
}

func TestValidateDefinitionSupportsBoundedIndexedCounterTableAndDefensiveCopies(t *testing.T) {
	definition := validIndexedCounterDefinition()

	selection, matched, err := modeldefs.ResolveDefinition(definition, modeldefs.Identity{
		Manufacturer: "ACME", Model: "Table 5000", SysObjectID: "1.3.6.1.4.1.55555.9",
	})
	if err != nil || !matched || selection.IndexedCounter == nil {
		t.Fatalf("ResolveDefinition() = %+v, %t, %v", selection, matched, err)
	}
	selection.IndexedCounter.Metrics[0].Selectors[0] = "changed"
	second, secondMatched, secondErr := modeldefs.ResolveDefinition(definition, modeldefs.Identity{
		Manufacturer: "ACME", Model: "Table 5000", SysObjectID: "1.3.6.1.4.1.55555.9",
	})
	if secondErr != nil || !secondMatched || second.IndexedCounter.Metrics[0].Selectors[0] == "changed" {
		t.Fatalf("second ResolveDefinition() = %+v, %t, %v; bundle storage was mutated", second, secondMatched, secondErr)
	}
}

func TestValidateDefinitionRejectsUnsafeIndexedCounterTables(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*modeldefs.Definition)
		want   string
	}{
		{name: "standard selector branch", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedCounter.SelectorOID = "1.3.6.1.2.1.43.10.2.1.4"
		}, want: "private enterprise"},
		{name: "same columns", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedCounter.ValueOID = definition.IndexedCounter.SelectorOID
		}, want: "must differ"},
		{name: "unsupported selector type", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedCounter.SelectorType = "regex"
		}, want: "selector_type"},
		{name: "noncanonical integer selector", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedCounter.Metrics[0].Selectors[0] = "01"
		}, want: "canonical"},
		{name: "selector reused across metrics", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedCounter.Metrics = append(definition.IndexedCounter.Metrics, modeldefs.IndexedCounterMetric{
				Metric: "mono", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"1"},
			})
		}, want: "assigned more than once"},
		{name: "partial sum shape", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedCounter.Metrics[0].Aggregation = modeldefs.ScalarAggregationSum
		}, want: "at least two"},
		{name: "indexed data on scalar strategy", mutate: func(definition *modeldefs.Definition) {
			definition.CounterStrategy = modeldefs.CounterStrategyScalarV1
			definition.ScalarCounter = &modeldefs.ScalarCounterDefinition{Metrics: []modeldefs.ScalarCounterMetric{{
				Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst,
				ValueType: modeldefs.ScalarValueInteger, OIDs: []string{"1.3.6.1.4.1.55555.8.0"},
			}}}
		}, want: "indexed_counter requires"},
		{name: "mono assertion without total", mutate: func(definition *modeldefs.Definition) {
			definition.TotalIsMono = true
			definition.IndexedCounter.Metrics[0].Metric = "scan"
		}, want: "requires a total metric"},
		{name: "mono assertion with indexed color metric", mutate: func(definition *modeldefs.Definition) {
			definition.TotalIsMono = true
			definition.IndexedCounter.Metrics = append(definition.IndexedCounter.Metrics, modeldefs.IndexedCounterMetric{
				Metric: "color", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"2"},
			})
		}, want: "contradicts an indexed color metric"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			definition := validIndexedCounterDefinition()
			test.mutate(&definition)
			err := modeldefs.ValidateDefinition(definition)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateDefinition() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestValidateDefinitionSupportsFoldedStringTableSelectors(t *testing.T) {
	definition := validIndexedCounterDefinition()
	definition.IndexedCounter.SelectorType = modeldefs.IndexedSelectorString
	definition.IndexedCounter.Metrics[0].Selectors = []string{"Device Total"}

	if err := modeldefs.ValidateDefinition(definition); err != nil {
		t.Fatalf("ValidateDefinition() error = %v", err)
	}
}

func TestValidateDefinitionSupportsBoundedIndexedTonerTable(t *testing.T) {
	definition := validIndexedTonerDefinition()

	selection, matched, err := modeldefs.ResolveDefinition(definition, modeldefs.Identity{
		Manufacturer: "ACME", Model: "Toner Table 5000", SysObjectID: "1.3.6.1.4.1.55555.9",
	})
	if err != nil || !matched || selection.IndexedToner == nil {
		t.Fatalf("ResolveDefinition() = %+v, %t, %v", selection, matched, err)
	}
	selection.IndexedToner.Toners[0].Name = "changed"
	second, _, secondErr := modeldefs.ResolveDefinition(definition, modeldefs.Identity{
		Manufacturer: "ACME", Model: "Toner Table 5000", SysObjectID: "1.3.6.1.4.1.55555.9",
	})
	if secondErr != nil || second.IndexedToner.Toners[0].Name == "changed" {
		t.Fatal("ResolveDefinition() exposed mutable indexed toner storage")
	}
}

func TestValidateDefinitionRejectsUnsafeIndexedTonerTables(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*modeldefs.Definition)
		want   string
	}{
		{name: "same selector and level", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedToner.LevelOID = definition.IndexedToner.SelectorOID
		}, want: "must differ"},
		{name: "ratio without capacity", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedToner.Toners[0].Mode = modeldefs.ScalarTonerModeRatio
		}, want: "capacity_oid"},
		{name: "unused capacity", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedToner.CapacityOID = "1.3.6.1.4.1.55555.8.1.4"
		}, want: "requires at least one"},
		{name: "duplicate selector", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedToner.Toners = append(definition.IndexedToner.Toners, modeldefs.IndexedTonerEntry{
				Selector: "1", Mode: modeldefs.ScalarTonerModePercent, Name: "Cyan Toner", Color: "cyan",
			})
		}, want: "duplicate selector"},
		{name: "partial chromatic set", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedToner.Toners = append(definition.IndexedToner.Toners, modeldefs.IndexedTonerEntry{
				Selector: "2", Mode: modeldefs.ScalarTonerModePercent, Name: "Cyan Toner", Color: "cyan",
			})
		}, want: "complete black/cyan/magenta/yellow"},
		{name: "monochrome assertion with chromatic toner table", mutate: func(definition *modeldefs.Definition) {
			definition.TotalIsMono = true
			for index, color := range []string{"cyan", "magenta", "yellow"} {
				definition.IndexedToner.Toners = append(definition.IndexedToner.Toners, modeldefs.IndexedTonerEntry{
					Selector: fmt.Sprintf("%d", index+2), Mode: modeldefs.ScalarTonerModePercent,
					Name: strings.ToUpper(color[:1]) + color[1:] + " Toner", Color: color,
				})
			}
		}, want: "total_is_mono contradicts chromatic indexed toner"},
		{name: "table data on scalar strategy", mutate: func(definition *modeldefs.Definition) {
			definition.TonerStrategy = modeldefs.TonerStrategyScalarV1
			definition.ScalarToners = []modeldefs.ScalarTonerDefinition{{
				OID: "1.3.6.1.4.1.55555.8.2.0", Name: "Black Toner", Color: "black",
				ValueType: modeldefs.ScalarValueInteger,
			}}
		}, want: "indexed_toner requires"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			definition := validIndexedTonerDefinition()
			test.mutate(&definition)
			err := modeldefs.ValidateDefinition(definition)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateDefinition() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestValidateDefinitionSupportsBoundedActiveErrorTable(t *testing.T) {
	definition := validIndexedErrorDefinition()

	selection, matched, err := modeldefs.ResolveDefinition(definition, modeldefs.Identity{
		Manufacturer: "ACME", Model: "Error Table 5000", SysObjectID: "1.3.6.1.4.1.55555.9",
	})
	if err != nil || !matched || selection.IndexedError == nil || selection.IndexedError.KeyPrefix != "engine" {
		t.Fatalf("ResolveDefinition() = %+v, %t, %v", selection, matched, err)
	}
	selection.IndexedError.KeyPrefix = "changed"
	second, _, _ := modeldefs.ResolveDefinition(definition, modeldefs.Identity{
		Manufacturer: "ACME", Model: "Error Table 5000", SysObjectID: "1.3.6.1.4.1.55555.9",
	})
	if second.IndexedError.KeyPrefix == "changed" {
		t.Fatal("ResolveDefinition() exposed mutable indexed error storage")
	}
}

func TestValidateDefinitionRejectsUnsafeActiveErrorTables(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*modeldefs.Definition)
		want   string
	}{
		{name: "standard branch", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedError.DescriptionOID = "1.3.6.1.2.1.43.18.1.1.8"
		}, want: "private enterprise"},
		{name: "unsupported value type", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedError.ValueType = modeldefs.ScalarValueDecimalString
		}, want: "value_type"},
		{name: "missing support proof", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedError.ProofOID = ""
		}, want: "proof_oid"},
		{name: "overlapping support proof", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedError.ProofOID = definition.IndexedError.DescriptionOID + ".1"
		}, want: "disjoint"},
		{name: "unsafe key", mutate: func(definition *modeldefs.Definition) {
			definition.IndexedError.KeyPrefix = "Engine Error"
		}, want: "key_prefix"},
		{name: "table data on scalar strategy", mutate: func(definition *modeldefs.Definition) {
			definition.ErrorStrategy = modeldefs.ErrorStrategyScalarV1
			definition.ScalarErrors = []modeldefs.ScalarErrorDefinition{{
				Key: "engine", OID: "1.3.6.1.4.1.55555.9.1.0",
				ValueType: modeldefs.ScalarValueString, ClearValues: []string{"ready"},
			}}
		}, want: "indexed_error requires"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			definition := validIndexedErrorDefinition()
			test.mutate(&definition)
			err := modeldefs.ValidateDefinition(definition)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateDefinition() error = %v, want %q", err, test.want)
			}
		})
	}
}

func validScalarDefinition() modeldefs.Definition {
	return modeldefs.Definition{
		ID: "acme-office-5000", Priority: 100, Manufacturer: "ACME", ModelPattern: `^Office 5000$`,
		SysObjectIDPrefix: "1.3.6.1.4.1.55555", CounterStrategy: modeldefs.CounterStrategyScalarV1,
		TonerStrategy: modeldefs.TonerStrategyScalarV1, ErrorStrategy: modeldefs.ErrorStrategyScalarV1,
		SerialOIDs: []string{"1.3.6.1.4.1.55555.1.0"},
		ScalarCounter: &modeldefs.ScalarCounterDefinition{
			Metrics: []modeldefs.ScalarCounterMetric{{
				Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst,
				ValueType: modeldefs.ScalarValueInteger, OIDs: []string{"1.3.6.1.4.1.55555.2.0"},
			}},
		},
		ScalarToners: []modeldefs.ScalarTonerDefinition{{
			OID: "1.3.6.1.4.1.55555.3.0", Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger,
		}},
		ScalarErrors: []modeldefs.ScalarErrorDefinition{{
			Key: "engine-status", OID: "1.3.6.1.4.1.55555.4.0",
			ValueType: modeldefs.ScalarValueString, ClearValues: []string{"0", "ready"},
		}},
	}
}

func validIndexedCounterDefinition() modeldefs.Definition {
	return modeldefs.Definition{
		ID: "acme-table-5000", Priority: 100, Manufacturer: "ACME", ModelPattern: `^Table 5000$`,
		SysObjectIDPrefix: "1.3.6.1.4.1.55555", CounterStrategy: modeldefs.CounterStrategyIndexedV1,
		TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
		IndexedCounter: &modeldefs.IndexedCounterDefinition{
			SelectorOID: "1.3.6.1.4.1.55555.7.1.2", SelectorType: modeldefs.IndexedSelectorInteger,
			ValueOID: "1.3.6.1.4.1.55555.7.1.3", ValueType: modeldefs.ScalarValueInteger,
			Metrics: []modeldefs.IndexedCounterMetric{{
				Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"1"},
			}},
		},
	}
}

func validIndexedTonerDefinition() modeldefs.Definition {
	return modeldefs.Definition{
		ID: "acme-toner-table-5000", Priority: 100, Manufacturer: "ACME", ModelPattern: `^Toner Table 5000$`,
		SysObjectIDPrefix: "1.3.6.1.4.1.55555", CounterStrategy: "builtin:standard",
		TonerStrategy: modeldefs.TonerStrategyIndexedV1, ErrorStrategy: "builtin:standard",
		IndexedToner: &modeldefs.IndexedTonerDefinition{
			SelectorOID: "1.3.6.1.4.1.55555.8.1.2", SelectorType: modeldefs.IndexedSelectorInteger,
			LevelOID: "1.3.6.1.4.1.55555.8.1.3", ValueType: modeldefs.ScalarValueInteger,
			Toners: []modeldefs.IndexedTonerEntry{{
				Selector: "1", Mode: modeldefs.ScalarTonerModePercent, Name: "Black Toner", Color: "black",
			}},
		},
	}
}

func validIndexedErrorDefinition() modeldefs.Definition {
	return modeldefs.Definition{
		ID: "acme-error-table-5000", Priority: 100, Manufacturer: "ACME", ModelPattern: `^Error Table 5000$`,
		SysObjectIDPrefix: "1.3.6.1.4.1.55555", CounterStrategy: "builtin:standard",
		TonerStrategy: "builtin:standard", ErrorStrategy: modeldefs.ErrorStrategyIndexedV1,
		IndexedError: &modeldefs.IndexedErrorDefinition{
			DescriptionOID: "1.3.6.1.4.1.55555.9.1.3", ValueType: modeldefs.ScalarValueString,
			KeyPrefix: "engine", ProofOID: "1.3.6.1.4.1.55555.9.1.1.0",
			ProofValueType: modeldefs.ScalarValueInteger,
		},
	}
}
