package snmp

import (
	"math"
	"strconv"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

const maxIndexedCounterRows = 512
const maxIndexedErrorRows = 16

// ADR-0115
func collectIndexedCounters(sess Session, definition *modeldefs.IndexedCounterDefinition) VendorCounters {
	if definition == nil {
		return VendorCounters{}
	}
	selectors, selectorErr := strictWalk(sess, definition.SelectorOID)
	values, valueErr := strictWalk(sess, definition.ValueOID)
	if selectorErr != nil || valueErr != nil || len(selectors) == 0 || len(selectors) > maxIndexedCounterRows ||
		len(values) == 0 || len(values) > maxIndexedCounterRows {
		return VendorCounters{}
	}
	selectorRows := indexBySuffix(definition.SelectorOID, selectors)
	valueRows := indexBySuffix(definition.ValueOID, values)
	if len(selectorRows) != len(valueRows) {
		return VendorCounters{}
	}
	rows := make(map[string][]int64, len(selectorRows))
	for suffix, selectorPDU := range selectorRows {
		valuePDU, exists := valueRows[suffix]
		if !exists {
			return VendorCounters{}
		}
		selector, ok := indexedSelectorValue(selectorPDU, definition.SelectorType)
		if !ok {
			return VendorCounters{}
		}
		value, ok := scalarNumericPDU(valuePDU, definition.ValueType)
		if !ok || value < 0 {
			return VendorCounters{}
		}
		rows[selector] = append(rows[selector], value)
	}

	counters := VendorCounters{}
	for _, metric := range definition.Metrics {
		value := collectIndexedCounterMetric(rows, metric, definition.SelectorType)
		switch metric.Metric {
		case "total":
			counters.Total = value
		case "mono":
			counters.Mono = value
		case "color":
			counters.Color = value
		case "scan":
			counters.Scan = value
		}
	}
	return sanitizeVendorCounters(counters)
}

// ADR-0115
func collectIndexedToners(sess Session, definition *modeldefs.IndexedTonerDefinition) ([]Supply, bool) {
	if definition == nil {
		return nil, false
	}
	selectorPDUs, selectorErr := strictWalk(sess, definition.SelectorOID)
	levelPDUs, levelErr := strictWalk(sess, definition.LevelOID)
	if selectorErr != nil || levelErr != nil || len(selectorPDUs) == 0 || len(selectorPDUs) > maxIndexedCounterRows ||
		len(levelPDUs) == 0 || len(levelPDUs) > maxIndexedCounterRows {
		return nil, false
	}
	selectorRows := indexBySuffix(definition.SelectorOID, selectorPDUs)
	levelRows := indexBySuffix(definition.LevelOID, levelPDUs)
	if len(selectorRows) != len(levelRows) {
		return nil, false
	}
	capacityRows := map[string]PDU{}
	if definition.CapacityOID != "" {
		capacityPDUs, err := strictWalk(sess, definition.CapacityOID)
		if err != nil || len(capacityPDUs) == 0 || len(capacityPDUs) > maxIndexedCounterRows {
			return nil, false
		}
		capacityRows = indexBySuffix(definition.CapacityOID, capacityPDUs)
		if len(capacityRows) != len(selectorRows) {
			return nil, false
		}
	}

	selectors := make(map[string][]string, len(selectorRows))
	levels := make(map[string]int64, len(levelRows))
	capacities := make(map[string]int64, len(capacityRows))
	for suffix, selectorPDU := range selectorRows {
		if _, exists := levelRows[suffix]; !exists {
			return nil, false
		}
		selector, ok := indexedSelectorValue(selectorPDU, definition.SelectorType)
		if !ok {
			return nil, false
		}
		level, ok := scalarNumericPDU(levelRows[suffix], definition.ValueType)
		if !ok {
			return nil, false
		}
		selectors[selector] = append(selectors[selector], suffix)
		levels[suffix] = level
		if definition.CapacityOID != "" {
			capacityPDU, exists := capacityRows[suffix]
			if !exists {
				return nil, false
			}
			capacity, valid := scalarNumericPDU(capacityPDU, definition.ValueType)
			if !valid {
				return nil, false
			}
			capacities[suffix] = capacity
		}
	}

	supplies := make([]Supply, 0, len(definition.Toners))
	for _, toner := range definition.Toners {
		matches := selectors[canonicalIndexedSelector(toner.Selector, definition.SelectorType)]
		if len(matches) != 1 {
			return nil, false
		}
		suffix := matches[0]
		level := levels[suffix]
		switch toner.Mode {
		case modeldefs.ScalarTonerModePercent:
			if level < 0 || level > 100 {
				return nil, false
			}
			supplies = append(supplies, pctSupply(toner.Name, "toner", toner.Color, int(level)))
		case modeldefs.ScalarTonerModeRatio:
			capacity, exists := capacities[suffix]
			percentage, valid := exactRatioPercentage(level, capacity)
			if !exists || !valid {
				return nil, false
			}
			supply := pctSupply(toner.Name, "toner", toner.Color, percentage)
			supply.LevelRaw = int64Pointer(level)
			supply.MaxCapacity = int64Pointer(capacity)
			supply.Unit = ""
			supplies = append(supplies, supply)
		default:
			return nil, false
		}
	}
	return supplies, true
}

// ADR-0115
func collectIndexedErrors(sess Session, definition *modeldefs.IndexedErrorDefinition) ([]ScalarFault, bool) {
	if definition == nil {
		return nil, false
	}
	proofPDUs, proofErr := strictGet(sess, []string{definition.ProofOID})
	if proofErr != nil {
		return nil, false
	}
	proof, proofOK := scalarStatusByOID(proofPDUs, definition.ProofOID, definition.ProofValueType)
	if !proofOK || proof == "" || (definition.ProofValueType == modeldefs.ScalarValueInteger && strings.HasPrefix(proof, "-")) {
		return nil, false
	}
	pdus, err := strictWalk(sess, definition.DescriptionOID)
	if err != nil || len(pdus) > maxIndexedErrorRows {
		return nil, false
	}
	rows := indexBySuffix(definition.DescriptionOID, pdus)
	faults := make([]ScalarFault, 0, len(rows))
	for _, suffix := range sortedSuffixes(rows) {
		key := definition.KeyPrefix + "." + suffix
		if len(key) > 128 {
			return nil, false
		}
		pdu := rows[suffix]
		var description string
		switch definition.ValueType {
		case modeldefs.ScalarValueInteger:
			if !pdu.IsInt || pdu.Int < 0 {
				return nil, false
			}
			description = strconv.FormatInt(pdu.Int, 10)
		case modeldefs.ScalarValueString:
			if pdu.IsInt || len(pdu.Bytes) == 0 || len(pdu.Bytes) > 1024 {
				return nil, false
			}
			description = sanitizeAlertText(pdu.String())
			if description == "" {
				return nil, false
			}
		default:
			return nil, false
		}
		faults = append(faults, ScalarFault{Key: key, Description: description})
	}
	return faults, true
}

func collectIndexedCounterMetric(
	rows map[string][]int64,
	metric modeldefs.IndexedCounterMetric,
	selectorType string,
) *int64 {
	if metric.Aggregation == modeldefs.ScalarAggregationFirst {
		for _, selector := range metric.Selectors {
			matches := rows[canonicalIndexedSelector(selector, selectorType)]
			switch len(matches) {
			case 0:
				continue
			case 1:
				return int64Pointer(matches[0])
			default:
				return nil
			}
		}
		return nil
	}
	var total int64
	for _, selector := range metric.Selectors {
		matches := rows[canonicalIndexedSelector(selector, selectorType)]
		if len(matches) != 1 || matches[0] > math.MaxInt64-total {
			return nil
		}
		total += matches[0]
	}
	return int64Pointer(total)
}

func indexedSelectorValue(pdu PDU, selectorType string) (string, bool) {
	switch selectorType {
	case modeldefs.IndexedSelectorInteger:
		if !pdu.IsInt {
			return "", false
		}
		return strconv.FormatInt(pdu.Int, 10), true
	case modeldefs.IndexedSelectorString:
		if pdu.IsInt || len(pdu.Bytes) == 0 || len(pdu.Bytes) > 256 {
			return "", false
		}
		value, ok := strictIdentityText(pdu.String(), 256)
		if !ok {
			return "", false
		}
		return strings.ToLower(value), true
	default:
		return "", false
	}
}

func canonicalIndexedSelector(selector, selectorType string) string {
	if selectorType == modeldefs.IndexedSelectorString {
		return strings.ToLower(selector)
	}
	return selector
}
