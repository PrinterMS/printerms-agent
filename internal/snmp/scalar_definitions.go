package snmp

import (
	"math"
	"math/bits"
	"strconv"
	"strings"
	"unicode"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

func CollectDefinedSerial(sess Session, serialOIDs []string) string {
	if len(serialOIDs) == 0 {
		return ""
	}
	pdus, err := strictGet(sess, serialOIDs)
	if err != nil {
		return ""
	}
	return firstScalarString(pdus, serialOIDs)
}

func collectScalarCounters(sess Session, definition *modeldefs.ScalarCounterDefinition) VendorCounters {
	if definition == nil {
		return VendorCounters{}
	}
	oids := make([]string, 0)
	for _, metric := range definition.Metrics {
		oids = append(oids, metric.OIDs...)
	}
	requested := uniqueStrings(oids)
	pdus, err := strictGet(sess, requested)
	if err != nil {
		return VendorCounters{}
	}
	counters := VendorCounters{}
	for _, metric := range definition.Metrics {
		value := collectScalarMetric(pdus, metric)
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

func collectScalarMetric(pdus []PDU, metric modeldefs.ScalarCounterMetric) *int64 {
	if metric.Aggregation == modeldefs.ScalarAggregationFirst {
		for _, oid := range metric.OIDs {
			if value, ok := scalarNumericByOID(pdus, oid, metric.ValueType); ok && value >= 0 {
				return int64Pointer(value)
			}
		}
		return nil
	}
	var total int64
	for _, oid := range metric.OIDs {
		value, ok := scalarNumericByOID(pdus, oid, metric.ValueType)
		if !ok || value < 0 || value > math.MaxInt64-total {
			return nil
		}
		total += value
	}
	return int64Pointer(total)
}

func collectScalarToners(sess Session, definitions []modeldefs.ScalarTonerDefinition) ([]Supply, bool) {
	if len(definitions) == 0 {
		return nil, false
	}
	oids := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		oids = append(oids, definition.OID, definition.LevelOID, definition.CapacityOID)
	}
	requested := uniqueNonEmptyStrings(oids)
	pdus, err := strictGet(sess, requested)
	if err != nil {
		return nil, false
	}
	supplies := make([]Supply, 0, len(definitions))
	for _, definition := range definitions {
		if definition.Mode == modeldefs.ScalarTonerModeRatio {
			level, levelOK := scalarNumericByOID(pdus, definition.LevelOID, definition.ValueType)
			capacity, capacityOK := scalarNumericByOID(pdus, definition.CapacityOID, definition.ValueType)
			percentage, ratioOK := exactRatioPercentage(level, capacity)
			if !levelOK || !capacityOK || !ratioOK {
				return nil, false
			}
			supply := pctSupply(definition.Name, "toner", definition.Color, percentage)
			supply.LevelRaw = int64Pointer(level)
			supply.MaxCapacity = int64Pointer(capacity)
			supply.Unit = ""
			supplies = append(supplies, supply)
			continue
		}
		value, ok := scalarNumericByOID(pdus, definition.OID, definition.ValueType)
		if !ok || value < 0 || value > 100 {
			return nil, false
		}
		supplies = append(supplies, pctSupply(definition.Name, "toner", definition.Color, int(value)))
	}
	return supplies, true
}

// ADR-0117
func exactRatioPercentage(level, capacity int64) (int, bool) {
	if level < 0 || capacity <= 0 || level > capacity {
		return 0, false
	}
	high, low := bits.Mul64(uint64(level), 100)                    //nolint:gosec // nonnegative values checked above
	quotient, remainder := bits.Div64(high, low, uint64(capacity)) //nolint:gosec // positive checked above
	roundUpAt := uint64(capacity)/2 + uint64(capacity)%2           //nolint:gosec // positive checked above
	if remainder >= roundUpAt {
		quotient++
	}
	if quotient > 100 {
		return 0, false
	}
	return int(quotient), true
}

// ADR-0117
type ScalarFault struct {
	Key         string
	Description string
}

func collectScalarErrors(sess Session, definitions []modeldefs.ScalarErrorDefinition) ([]ScalarFault, bool) {
	if len(definitions) == 0 {
		return nil, false
	}
	oids := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		oids = append(oids, definition.OID)
	}
	pdus, err := strictGet(sess, oids)
	if err != nil {
		return nil, false
	}
	active := make([]ScalarFault, 0, len(definitions))
	for _, definition := range definitions {
		value, ok := scalarStatusByOID(pdus, definition.OID, definition.ValueType)
		if !ok {
			return nil, false
		}
		if containsFold(definition.ClearValues, value) {
			continue
		}
		if value == "" {
			return nil, false
		}
		active = append(active, ScalarFault{Key: definition.Key, Description: value})
	}
	return active, true
}

func scalarNumericByOID(pdus []PDU, oid, valueType string) (int64, bool) {
	pdu, found := firstByOID(pdus, oid)
	if !found {
		return 0, false
	}
	return scalarNumericPDU(pdu, valueType)
}

func scalarNumericPDU(pdu PDU, valueType string) (int64, bool) {
	switch valueType {
	case modeldefs.ScalarValueInteger:
		return pdu.Int, pdu.IsInt
	case modeldefs.ScalarValueDecimalString:
		if pdu.IsInt {
			return 0, false
		}
		value := strings.TrimSpace(pdu.String())
		if value == "" || len(value) > 20 {
			return 0, false
		}
		for _, character := range value {
			if character < '0' || character > '9' {
				return 0, false
			}
		}
		parsed, err := strconv.ParseInt(value, 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func scalarStatusByOID(pdus []PDU, oid, valueType string) (string, bool) {
	pdu, found := firstByOID(pdus, oid)
	if !found {
		return "", false
	}
	switch valueType {
	case modeldefs.ScalarValueInteger:
		if !pdu.IsInt {
			return "", false
		}
		return strconv.FormatInt(pdu.Int, 10), true
	case modeldefs.ScalarValueString:
		if pdu.IsInt {
			return "", false
		}
		return sanitizeAlertText(pdu.String()), true
	default:
		return "", false
	}
}

func firstScalarString(pdus []PDU, oids []string) string {
	for _, oid := range oids {
		pdu, found := firstByOID(pdus, oid)
		if !found || pdu.IsInt {
			continue
		}
		if value, ok := strictIdentityText(pdu.String(), 256); ok {
			return value
		}
	}
	return ""
}

// ADR-0117
func strictIdentityText(value string, maxBytes int) (string, bool) {
	value = strings.TrimFunc(decodeLegacyText(value), func(character rune) bool {
		return character == 0 || unicode.IsSpace(character)
	})
	if value == "" || len(value) > maxBytes || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", false
	}
	return value, true
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}
	return unique
}

func uniqueNonEmptyStrings(values []string) []string {
	filtered := values[:0]
	for _, value := range values {
		if value != "" {
			filtered = append(filtered, value)
		}
	}
	return uniqueStrings(filtered)
}

func containsFold(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}

func int64Pointer(value int64) *int64 { return &value }
