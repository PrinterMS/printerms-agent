package modeldefs

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

var scalarKeyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

const (
	CounterStrategyScalarV1  = "remote:scalar-counters-v1"
	CounterStrategyIndexedV1 = "remote:indexed-counter-table-v1"
	TonerStrategyScalarV1    = "remote:percent-toners-v1"
	TonerStrategyScalarV2    = "remote:toner-scalars-v2"
	TonerStrategyIndexedV1   = "remote:indexed-toner-table-v1"
	ErrorStrategyScalarV1    = "remote:status-scalars-v1"
	ErrorStrategyIndexedV1   = "remote:active-error-table-v1"

	ScalarValueInteger       = "integer"
	ScalarValueDecimalString = "decimal_string"
	ScalarValueString        = "string"
	ScalarAggregationFirst   = "first"
	ScalarAggregationSum     = "sum_required"
	ScalarTonerModePercent   = "percent"
	ScalarTonerModeRatio     = "level_capacity"
	IndexedSelectorInteger   = "integer"
	IndexedSelectorString    = "string_folded"
)

const (
	maxCustomOIDs       = 32
	maxCounterMetrics   = 4
	maxMetricOIDs       = 8
	maxSerialOIDs       = 4
	maxScalarToners     = 16
	maxScalarErrors     = 8
	maxScalarClearValue = 8
	maxIndexedSelectors = 16
	maxOIDBytes         = 128
	maxLabelBytes       = 80
)

// ADR-0104
type ScalarCounterDefinition struct {
	Metrics []ScalarCounterMetric `json:"metrics"`
}

// ADR-0104
type ScalarCounterMetric struct {
	Metric      string   `json:"metric"`
	Aggregation string   `json:"aggregation"`
	ValueType   string   `json:"value_type"`
	OIDs        []string `json:"oids"`
}

// ADR-0104
type IndexedCounterDefinition struct {
	SelectorOID  string                 `json:"selector_oid"`
	SelectorType string                 `json:"selector_type"`
	ValueOID     string                 `json:"value_oid"`
	ValueType    string                 `json:"value_type"`
	Metrics      []IndexedCounterMetric `json:"metrics"`
}

// ADR-0104
type IndexedCounterMetric struct {
	Metric      string   `json:"metric"`
	Aggregation string   `json:"aggregation"`
	Selectors   []string `json:"selectors"`
}

// ADR-0104
type ScalarTonerDefinition struct {
	Mode        string `json:"mode,omitempty"`
	OID         string `json:"oid,omitempty"`
	LevelOID    string `json:"level_oid,omitempty"`
	CapacityOID string `json:"capacity_oid,omitempty"`
	Name        string `json:"name"`
	Color       string `json:"color"`
	ValueType   string `json:"value_type"`
}

// ADR-0104
type IndexedTonerDefinition struct {
	SelectorOID  string              `json:"selector_oid"`
	SelectorType string              `json:"selector_type"`
	LevelOID     string              `json:"level_oid"`
	CapacityOID  string              `json:"capacity_oid,omitempty"`
	ValueType    string              `json:"value_type"`
	Toners       []IndexedTonerEntry `json:"toners"`
}

// ADR-0104
type IndexedTonerEntry struct {
	Selector string `json:"selector"`
	Mode     string `json:"mode"`
	Name     string `json:"name"`
	Color    string `json:"color"`
}

// ADR-0104
type ScalarErrorDefinition struct {
	Key         string   `json:"key"`
	OID         string   `json:"oid"`
	ValueType   string   `json:"value_type"`
	ClearValues []string `json:"clear_values"`
}

// ADR-0104
type IndexedErrorDefinition struct {
	DescriptionOID string `json:"description_oid"`
	ValueType      string `json:"value_type"`
	KeyPrefix      string `json:"key_prefix"`
	ProofOID       string `json:"proof_oid"`
	ProofValueType string `json:"proof_value_type"`
}

func validateScalarCollectors(definition Definition, index int) error {
	hasCustom := len(definition.SerialOIDs) > 0 || definition.CounterStrategy == CounterStrategyScalarV1 ||
		definition.CounterStrategy == CounterStrategyIndexedV1 ||
		definition.TonerStrategy == TonerStrategyScalarV1 || definition.TonerStrategy == TonerStrategyScalarV2 ||
		definition.TonerStrategy == TonerStrategyIndexedV1 ||
		definition.ErrorStrategy == ErrorStrategyScalarV1 || definition.ErrorStrategy == ErrorStrategyIndexedV1
	if hasCustom {
		if definition.SysObjectIDPrefix == "" {
			return fmt.Errorf("definitions[%d] custom strategies require sys_object_id_prefix", index)
		}
		if !anchoredPattern(definition.ModelPattern) && !anchoredPattern(definition.SysDescrPattern) {
			return fmt.Errorf("definitions[%d] custom strategies require an anchored model_pattern or sys_descr_pattern", index)
		}
	}
	if len(definition.SerialOIDs) > maxSerialOIDs {
		return fmt.Errorf("definitions[%d] serial_oids exceed %d", index, maxSerialOIDs)
	}
	if err := validateUniqueOIDs(definition.SerialOIDs, "serial_oids"); err != nil {
		return fmt.Errorf("definitions[%d]: %w", index, err)
	}
	if definition.CounterStrategy == CounterStrategyScalarV1 {
		if err := validateScalarCounter(definition.ScalarCounter); err != nil {
			return fmt.Errorf("definitions[%d] scalar_counter: %w", index, err)
		}
	} else if definition.ScalarCounter != nil {
		return fmt.Errorf("definitions[%d] scalar_counter requires counter_strategy %q", index, CounterStrategyScalarV1)
	}
	if definition.CounterStrategy == CounterStrategyIndexedV1 {
		if err := validateIndexedCounter(definition.IndexedCounter); err != nil {
			return fmt.Errorf("definitions[%d] indexed_counter: %w", index, err)
		}
	} else if definition.IndexedCounter != nil {
		return fmt.Errorf("definitions[%d] indexed_counter requires counter_strategy %q", index, CounterStrategyIndexedV1)
	}
	if definition.TonerStrategy == TonerStrategyScalarV1 || definition.TonerStrategy == TonerStrategyScalarV2 {
		if err := validateScalarToners(definition.ScalarToners, definition.TonerStrategy); err != nil {
			return fmt.Errorf("definitions[%d] scalar_toners: %w", index, err)
		}
	} else if definition.ScalarToners != nil {
		return fmt.Errorf("definitions[%d] scalar_toners require a remote toner scalar strategy", index)
	}
	if definition.TonerStrategy == TonerStrategyIndexedV1 {
		if err := validateIndexedToner(definition.IndexedToner); err != nil {
			return fmt.Errorf("definitions[%d] indexed_toner: %w", index, err)
		}
	} else if definition.IndexedToner != nil {
		return fmt.Errorf("definitions[%d] indexed_toner requires toner_strategy %q", index, TonerStrategyIndexedV1)
	}
	if definition.ErrorStrategy == ErrorStrategyScalarV1 {
		if err := validateScalarErrors(definition.ScalarErrors); err != nil {
			return fmt.Errorf("definitions[%d] scalar_errors: %w", index, err)
		}
	} else if definition.ScalarErrors != nil {
		return fmt.Errorf("definitions[%d] scalar_errors require error_strategy %q", index, ErrorStrategyScalarV1)
	}
	if definition.ErrorStrategy == ErrorStrategyIndexedV1 {
		if err := validateIndexedError(definition.IndexedError); err != nil {
			return fmt.Errorf("definitions[%d] indexed_error: %w", index, err)
		}
	} else if definition.IndexedError != nil {
		return fmt.Errorf("definitions[%d] indexed_error requires error_strategy %q", index, ErrorStrategyIndexedV1)
	}
	if countDefinitionOIDs(definition) > maxCustomOIDs {
		return fmt.Errorf("definitions[%d] custom strategies exceed %d OIDs", index, maxCustomOIDs)
	}
	return nil
}

func validateIndexedError(definition *IndexedErrorDefinition) error {
	if definition == nil {
		return errors.New("is required")
	}
	if err := validateEnterpriseOID(definition.DescriptionOID); err != nil {
		return fmt.Errorf("description_oid: %w", err)
	}
	if definition.ValueType != ScalarValueInteger && definition.ValueType != ScalarValueString {
		return errors.New("value_type is unsupported")
	}
	if err := validateEnterpriseOID(definition.ProofOID); err != nil {
		return fmt.Errorf("proof_oid: %w", err)
	}
	if definition.ProofOID == definition.DescriptionOID || overlappingOIDRoots(definition.ProofOID, definition.DescriptionOID) {
		return errors.New("proof_oid and description_oid must be disjoint")
	}
	if definition.ProofValueType != ScalarValueInteger && definition.ProofValueType != ScalarValueString {
		return errors.New("proof_value_type is unsupported")
	}
	if !scalarKeyPattern.MatchString(definition.KeyPrefix) || len(definition.KeyPrefix) > 32 {
		return errors.New("key_prefix must be 1-32 lowercase letters, digits, dots, underscores, or hyphens")
	}
	return nil
}

func validateIndexedToner(toner *IndexedTonerDefinition) error {
	if toner == nil {
		return errors.New("is required")
	}
	if err := validateEnterpriseOID(toner.SelectorOID); err != nil {
		return fmt.Errorf("selector_oid: %w", err)
	}
	if err := validateEnterpriseOID(toner.LevelOID); err != nil {
		return fmt.Errorf("level_oid: %w", err)
	}
	if toner.SelectorOID == toner.LevelOID {
		return errors.New("selector_oid and level_oid must differ")
	}
	if overlappingOIDRoots(toner.SelectorOID, toner.LevelOID) {
		return errors.New("selector_oid and level_oid must be disjoint column roots")
	}
	if toner.SelectorType != IndexedSelectorInteger && toner.SelectorType != IndexedSelectorString {
		return errors.New("selector_type is unsupported")
	}
	if !validScalarNumericType(toner.ValueType) {
		return errors.New("value_type is unsupported")
	}
	if len(toner.Toners) == 0 || len(toner.Toners) > maxScalarToners {
		return fmt.Errorf("toners must contain 1-%d entries", maxScalarToners)
	}
	seenSelectors := make(map[string]struct{}, len(toner.Toners))
	seenNames := make(map[string]struct{}, len(toner.Toners))
	seenColors := make(map[string]struct{}, len(toner.Toners))
	requiresCapacity := false
	for index, entry := range toner.Toners {
		canonical, err := validateIndexedSelector(entry.Selector, toner.SelectorType)
		if err != nil {
			return fmt.Errorf("toners[%d].selector: %w", index, err)
		}
		if _, exists := seenSelectors[canonical]; exists {
			return fmt.Errorf("toners contain duplicate selector %q", entry.Selector)
		}
		seenSelectors[canonical] = struct{}{}
		switch entry.Mode {
		case ScalarTonerModePercent:
		case ScalarTonerModeRatio:
			requiresCapacity = true
		default:
			return fmt.Errorf("toners[%d] has unsupported mode", index)
		}
		if err := validateLabel(entry.Name); err != nil {
			return fmt.Errorf("toners[%d].name: %w", index, err)
		}
		nameKey := strings.ToLower(entry.Name)
		if _, exists := seenNames[nameKey]; exists {
			return fmt.Errorf("toners contain duplicate name %q", entry.Name)
		}
		seenNames[nameKey] = struct{}{}
		switch entry.Color {
		case "black", "cyan", "magenta", "yellow":
		default:
			return fmt.Errorf("toners[%d] has unsupported color", index)
		}
		if _, exists := seenColors[entry.Color]; exists {
			return fmt.Errorf("toners contain duplicate color %q", entry.Color)
		}
		seenColors[entry.Color] = struct{}{}
	}
	if err := validateCanonicalTonerColors(seenColors); err != nil {
		return err
	}
	if requiresCapacity {
		if err := validateEnterpriseOID(toner.CapacityOID); err != nil {
			return fmt.Errorf("capacity_oid: %w", err)
		}
		if toner.CapacityOID == toner.SelectorOID || toner.CapacityOID == toner.LevelOID {
			return errors.New("capacity_oid must differ from selector_oid and level_oid")
		}
		if overlappingOIDRoots(toner.CapacityOID, toner.SelectorOID) || overlappingOIDRoots(toner.CapacityOID, toner.LevelOID) {
			return errors.New("capacity_oid must be a disjoint column root")
		}
	} else if toner.CapacityOID != "" {
		return errors.New("capacity_oid requires at least one level_capacity toner")
	}
	return nil
}

func validateCanonicalTonerColors(colors map[string]struct{}) error {
	_, cyan := colors["cyan"]
	_, magenta := colors["magenta"]
	_, yellow := colors["yellow"]
	if !cyan && !magenta && !yellow {
		if _, black := colors["black"]; !black {
			return errors.New("toner set requires black")
		}
		return nil
	}
	for _, color := range []string{"black", "cyan", "magenta", "yellow"} {
		if _, exists := colors[color]; !exists {
			return errors.New("chromatic toner set requires complete black/cyan/magenta/yellow")
		}
	}
	return nil
}

func validateIndexedCounter(counter *IndexedCounterDefinition) error {
	if counter == nil {
		return errors.New("is required")
	}
	if err := validateEnterpriseOID(counter.SelectorOID); err != nil {
		return fmt.Errorf("selector_oid: %w", err)
	}
	if err := validateEnterpriseOID(counter.ValueOID); err != nil {
		return fmt.Errorf("value_oid: %w", err)
	}
	if counter.SelectorOID == counter.ValueOID {
		return errors.New("selector_oid and value_oid must differ")
	}
	if overlappingOIDRoots(counter.SelectorOID, counter.ValueOID) {
		return errors.New("selector_oid and value_oid must be disjoint column roots")
	}
	if counter.SelectorType != IndexedSelectorInteger && counter.SelectorType != IndexedSelectorString {
		return errors.New("selector_type is unsupported")
	}
	if !validScalarNumericType(counter.ValueType) {
		return errors.New("value_type is unsupported")
	}
	if len(counter.Metrics) == 0 || len(counter.Metrics) > maxCounterMetrics {
		return fmt.Errorf("metrics must contain 1-%d entries", maxCounterMetrics)
	}
	seenMetrics := make(map[string]struct{}, len(counter.Metrics))
	seenSelectors := make(map[string]struct{})
	hasCount := false
	for metricIndex, metric := range counter.Metrics {
		switch metric.Metric {
		case "total", "mono", "color":
			hasCount = true
		case "scan":
		default:
			return fmt.Errorf("metrics[%d] has unsupported metric", metricIndex)
		}
		if _, exists := seenMetrics[metric.Metric]; exists {
			return fmt.Errorf("metrics contain duplicate metric %q", metric.Metric)
		}
		seenMetrics[metric.Metric] = struct{}{}
		if metric.Aggregation != ScalarAggregationFirst && metric.Aggregation != ScalarAggregationSum {
			return fmt.Errorf("metrics[%d] has unsupported aggregation", metricIndex)
		}
		if len(metric.Selectors) == 0 || len(metric.Selectors) > maxIndexedSelectors {
			return fmt.Errorf("metrics[%d] selectors must contain 1-%d entries", metricIndex, maxIndexedSelectors)
		}
		if metric.Aggregation == ScalarAggregationSum && len(metric.Selectors) < 2 {
			return fmt.Errorf("metrics[%d] sum_required needs at least two selectors", metricIndex)
		}
		for selectorIndex, selector := range metric.Selectors {
			canonical, err := validateIndexedSelector(selector, counter.SelectorType)
			if err != nil {
				return fmt.Errorf("metrics[%d].selectors[%d]: %w", metricIndex, selectorIndex, err)
			}
			if _, exists := seenSelectors[canonical]; exists {
				return fmt.Errorf("selector %q is assigned more than once", selector)
			}
			seenSelectors[canonical] = struct{}{}
		}
	}
	if !hasCount {
		return errors.New("requires total, mono, or color metric")
	}
	return nil
}

func validateIndexedSelector(selector, selectorType string) (string, error) {
	if selectorType == IndexedSelectorInteger {
		parsed, err := strconv.ParseInt(selector, 10, 64)
		if err != nil || strconv.FormatInt(parsed, 10) != selector {
			return "", errors.New("integer selector must use canonical base-10 form")
		}
		return selector, nil
	}
	if err := validateLabel(selector); err != nil {
		return "", err
	}
	return strings.ToLower(selector), nil
}

// ADR-0104
func validateCounterSemantics(definition Definition, index int) error {
	if !definition.TotalIsMono {
		return nil
	}
	if definition.SysObjectIDPrefix == "" ||
		(!anchoredPattern(definition.ModelPattern) && !anchoredPattern(definition.SysDescrPattern)) {
		return fmt.Errorf("definitions[%d] total_is_mono requires sys_object_id_prefix and an anchored model_pattern or sys_descr_pattern", index)
	}
	var metrics []string
	var colorContradiction, totalMissing string
	switch definition.CounterStrategy {
	case CounterStrategyScalarV1:
		colorContradiction, totalMissing = "contradicts a scalar color metric", "scalar strategy requires a total metric"
		if definition.ScalarCounter != nil {
			for _, metric := range definition.ScalarCounter.Metrics {
				metrics = append(metrics, metric.Metric)
			}
		}
	case CounterStrategyIndexedV1:
		colorContradiction, totalMissing = "contradicts an indexed color metric", "indexed strategy requires a total metric"
		if definition.IndexedCounter != nil {
			for _, metric := range definition.IndexedCounter.Metrics {
				metrics = append(metrics, metric.Metric)
			}
		}
	default:
		return nil
	}
	if slices.Contains(metrics, "color") {
		return fmt.Errorf("definitions[%d] total_is_mono %s", index, colorContradiction)
	}
	if !slices.Contains(metrics, "total") {
		return fmt.Errorf("definitions[%d] total_is_mono %s", index, totalMissing)
	}
	return nil
}

func validateTonerSemantics(definition Definition, index int) error {
	if !definition.TotalIsMono {
		return nil
	}
	for _, toner := range definition.ScalarToners {
		if toner.Color != "black" {
			return fmt.Errorf("definitions[%d] total_is_mono contradicts chromatic scalar toner %q", index, toner.Color)
		}
	}
	if definition.IndexedToner != nil {
		for _, toner := range definition.IndexedToner.Toners {
			if toner.Color != "black" {
				return fmt.Errorf("definitions[%d] total_is_mono contradicts chromatic indexed toner %q", index, toner.Color)
			}
		}
	}
	return nil
}

func validateScalarCounter(counter *ScalarCounterDefinition) error {
	if counter == nil {
		return errors.New("is required")
	}
	if len(counter.Metrics) == 0 || len(counter.Metrics) > maxCounterMetrics {
		return fmt.Errorf("metrics must contain 1-%d entries", maxCounterMetrics)
	}
	seen := make(map[string]struct{}, len(counter.Metrics))
	hasCount := false
	for index, metric := range counter.Metrics {
		switch metric.Metric {
		case "total", "mono", "color":
			hasCount = true
		case "scan":
		default:
			return fmt.Errorf("metrics[%d] has unsupported metric", index)
		}
		if _, exists := seen[metric.Metric]; exists {
			return fmt.Errorf("metrics contain duplicate metric %q", metric.Metric)
		}
		seen[metric.Metric] = struct{}{}
		if !validScalarNumericType(metric.ValueType) {
			return fmt.Errorf("metrics[%d] has unsupported value_type", index)
		}
		if metric.Aggregation != ScalarAggregationFirst && metric.Aggregation != ScalarAggregationSum {
			return fmt.Errorf("metrics[%d] has unsupported aggregation", index)
		}
		if len(metric.OIDs) == 0 || len(metric.OIDs) > maxMetricOIDs {
			return fmt.Errorf("metrics[%d] oids must contain 1-%d entries", index, maxMetricOIDs)
		}
		if metric.Aggregation == ScalarAggregationSum && len(metric.OIDs) < 2 {
			return fmt.Errorf("metrics[%d] sum_required needs at least two OIDs", index)
		}
		if err := validateUniqueOIDs(metric.OIDs, fmt.Sprintf("metrics[%d].oids", index)); err != nil {
			return err
		}
	}
	if !hasCount {
		return errors.New("requires total, mono, or color metric")
	}
	return nil
}

func validateScalarToners(toners []ScalarTonerDefinition, strategy string) error {
	if len(toners) == 0 || len(toners) > maxScalarToners {
		return fmt.Errorf("must contain 1-%d entries", maxScalarToners)
	}
	seenPrimaryOIDs := make(map[string]struct{}, len(toners))
	seenNames := make(map[string]struct{}, len(toners))
	seenColors := make(map[string]struct{}, len(toners))
	for index, toner := range toners {
		primaryOID, err := validateScalarTonerSource(toner, strategy)
		if err != nil {
			return fmt.Errorf("[%d]: %w", index, err)
		}
		if _, exists := seenPrimaryOIDs[primaryOID]; exists {
			return fmt.Errorf("contains duplicate level source oid %q", primaryOID)
		}
		seenPrimaryOIDs[primaryOID] = struct{}{}
		if err := validateLabel(toner.Name); err != nil {
			return fmt.Errorf("[%d].name: %w", index, err)
		}
		nameKey := strings.ToLower(toner.Name)
		if _, exists := seenNames[nameKey]; exists {
			return fmt.Errorf("contains duplicate name %q", toner.Name)
		}
		seenNames[nameKey] = struct{}{}
		switch toner.Color {
		case "black", "cyan", "magenta", "yellow":
		default:
			return fmt.Errorf("[%d] has unsupported color", index)
		}
		if _, exists := seenColors[toner.Color]; exists {
			return fmt.Errorf("contains duplicate color %q", toner.Color)
		}
		seenColors[toner.Color] = struct{}{}
		if !validScalarNumericType(toner.ValueType) {
			return fmt.Errorf("[%d] has unsupported value_type", index)
		}
	}
	return validateCanonicalTonerColors(seenColors)
}

func validateScalarTonerSource(toner ScalarTonerDefinition, strategy string) (string, error) {
	switch strategy {
	case TonerStrategyScalarV1:
		if toner.Mode != "" || toner.LevelOID != "" || toner.CapacityOID != "" {
			return "", errors.New("v1 permits only a direct oid")
		}
		if err := validateEnterpriseOID(toner.OID); err != nil {
			return "", fmt.Errorf("oid: %w", err)
		}
		return toner.OID, nil
	case TonerStrategyScalarV2:
		switch toner.Mode {
		case ScalarTonerModePercent:
			if toner.LevelOID != "" || toner.CapacityOID != "" {
				return "", errors.New("percent mode permits only oid")
			}
			if err := validateEnterpriseOID(toner.OID); err != nil {
				return "", fmt.Errorf("oid: %w", err)
			}
			return toner.OID, nil
		case ScalarTonerModeRatio:
			if toner.OID != "" {
				return "", errors.New("level_capacity mode does not permit oid")
			}
			if err := validateEnterpriseOID(toner.LevelOID); err != nil {
				return "", fmt.Errorf("level_oid: %w", err)
			}
			if err := validateEnterpriseOID(toner.CapacityOID); err != nil {
				return "", fmt.Errorf("capacity_oid: %w", err)
			}
			if toner.LevelOID == toner.CapacityOID {
				return "", errors.New("level_oid and capacity_oid must differ")
			}
			return toner.LevelOID, nil
		default:
			return "", fmt.Errorf("mode must be %q or %q", ScalarTonerModePercent, ScalarTonerModeRatio)
		}
	default:
		return "", errors.New("unsupported toner scalar strategy")
	}
}

func validateScalarErrors(sources []ScalarErrorDefinition) error {
	if len(sources) == 0 || len(sources) > maxScalarErrors {
		return fmt.Errorf("must contain 1-%d entries", maxScalarErrors)
	}
	seenOIDs := make(map[string]struct{}, len(sources))
	seenKeys := make(map[string]struct{}, len(sources))
	for index, source := range sources {
		if !scalarKeyPattern.MatchString(source.Key) {
			return fmt.Errorf("[%d].key must be 1-64 lowercase letters, digits, dots, underscores, or hyphens", index)
		}
		if _, exists := seenKeys[source.Key]; exists {
			return fmt.Errorf("contains duplicate key %q", source.Key)
		}
		seenKeys[source.Key] = struct{}{}
		if err := validateEnterpriseOID(source.OID); err != nil {
			return fmt.Errorf("[%d].oid: %w", index, err)
		}
		if _, exists := seenOIDs[source.OID]; exists {
			return fmt.Errorf("contains duplicate oid %q", source.OID)
		}
		seenOIDs[source.OID] = struct{}{}
		if source.ValueType != ScalarValueInteger && source.ValueType != ScalarValueString {
			return fmt.Errorf("[%d] has unsupported value_type", index)
		}
		if len(source.ClearValues) == 0 || len(source.ClearValues) > maxScalarClearValue {
			return fmt.Errorf("[%d].clear_values must contain 1-%d entries", index, maxScalarClearValue)
		}
		clearSeen := make(map[string]struct{}, len(source.ClearValues))
		for clearIndex, value := range source.ClearValues {
			if err := validateScalarClearValue(value, source.ValueType); err != nil {
				return fmt.Errorf("[%d].clear_values[%d]: %w", index, clearIndex, err)
			}
			key := strings.ToLower(value)
			if _, exists := clearSeen[key]; exists {
				return fmt.Errorf("[%d].clear_values contains duplicate %q", index, value)
			}
			clearSeen[key] = struct{}{}
		}
	}
	return nil
}

func validateUniqueOIDs(oids []string, field string) error {
	seen := make(map[string]struct{}, len(oids))
	for index, oid := range oids {
		if err := validateEnterpriseOID(oid); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, index, err)
		}
		if _, exists := seen[oid]; exists {
			return fmt.Errorf("%s contains duplicate oid %q", field, oid)
		}
		seen[oid] = struct{}{}
	}
	return nil
}

func validateEnterpriseOID(oid string) error {
	if len(oid) == 0 || len(oid) > maxOIDBytes || !oidPattern.MatchString(oid) {
		return fmt.Errorf("must be a canonical numeric OID of at most %d bytes", maxOIDBytes)
	}
	if !strings.HasPrefix(oid, "1.3.6.1.4.1.") {
		return errors.New("must be under the private enterprise branch 1.3.6.1.4.1")
	}
	return nil
}

func overlappingOIDRoots(left, right string) bool {
	return strings.HasPrefix(left, right+".") || strings.HasPrefix(right, left+".")
}

func validateLabel(value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > maxLabelBytes {
		return fmt.Errorf("must be trimmed and contain 1-%d bytes", maxLabelBytes)
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return errors.New("must not contain control characters")
		}
	}
	return nil
}

func validateScalarClearValue(value, valueType string) error {
	if valueType == ScalarValueString && value == "" {
		return nil
	}
	if err := validateLabel(value); err != nil {
		return err
	}
	if valueType != ScalarValueInteger {
		return nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || strconv.FormatInt(parsed, 10) != value {
		return errors.New("integer clear value must use canonical base-10 form")
	}
	return nil
}

func validScalarNumericType(valueType string) bool {
	return valueType == ScalarValueInteger || valueType == ScalarValueDecimalString
}

func anchoredPattern(pattern string) bool {
	return len(pattern) >= 2 && strings.HasPrefix(pattern, "^") && strings.HasSuffix(pattern, "$")
}

func countDefinitionOIDs(definition Definition) int {
	count := len(definition.SerialOIDs) + len(definition.ScalarErrors)
	for _, toner := range definition.ScalarToners {
		for _, oid := range []string{toner.OID, toner.LevelOID, toner.CapacityOID} {
			if oid != "" {
				count++
			}
		}
	}
	if definition.IndexedToner != nil {
		count += 2
		if definition.IndexedToner.CapacityOID != "" {
			count++
		}
	}
	if definition.IndexedError != nil {
		count += 2
	}
	if definition.IndexedCounter != nil {
		count += 2
	}
	if definition.ScalarCounter != nil {
		for _, metric := range definition.ScalarCounter.Metrics {
			count += len(metric.OIDs)
		}
	}
	return count
}

func cloneScalarCounter(source *ScalarCounterDefinition) *ScalarCounterDefinition {
	if source == nil {
		return nil
	}
	clone := &ScalarCounterDefinition{}
	clone.Metrics = make([]ScalarCounterMetric, len(source.Metrics))
	for index := range source.Metrics {
		clone.Metrics[index] = source.Metrics[index]
		clone.Metrics[index].OIDs = append([]string(nil), source.Metrics[index].OIDs...)
	}
	return clone
}

func cloneIndexedCounter(source *IndexedCounterDefinition) *IndexedCounterDefinition {
	if source == nil {
		return nil
	}
	clone := *source
	clone.Metrics = make([]IndexedCounterMetric, len(source.Metrics))
	for index := range source.Metrics {
		clone.Metrics[index] = source.Metrics[index]
		clone.Metrics[index].Selectors = append([]string(nil), source.Metrics[index].Selectors...)
	}
	return &clone
}

func cloneScalarToners(source []ScalarTonerDefinition) []ScalarTonerDefinition {
	return append([]ScalarTonerDefinition(nil), source...)
}

func cloneIndexedToner(source *IndexedTonerDefinition) *IndexedTonerDefinition {
	if source == nil {
		return nil
	}
	clone := *source
	clone.Toners = append([]IndexedTonerEntry(nil), source.Toners...)
	return &clone
}

func cloneScalarErrors(source []ScalarErrorDefinition) []ScalarErrorDefinition {
	clone := make([]ScalarErrorDefinition, len(source))
	for index := range source {
		clone[index] = source[index]
		clone[index].ClearValues = append([]string(nil), source[index].ClearValues...)
	}
	return clone
}

func cloneIndexedError(source *IndexedErrorDefinition) *IndexedErrorDefinition {
	if source == nil {
		return nil
	}
	clone := *source
	return &clone
}
