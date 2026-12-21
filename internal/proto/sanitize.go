package proto

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxManufacturerBytes = 128
	maxModelBytes        = 512
	maxFirmwareBytes     = 256
	maxHostnameBytes     = 253
)

// ADR-0097
func SanitizeDeviceRef(ref DeviceRef) DeviceRef {
	ref.Manufacturer = SanitizeIdentityText(ref.Manufacturer, maxManufacturerBytes)
	ref.Model = SanitizeIdentityText(ref.Model, maxModelBytes)
	ref.Firmware = SanitizeIdentityText(ref.Firmware, maxFirmwareBytes)
	ref.Hostname = SanitizeIdentityText(ref.Hostname, maxHostnameBytes)
	return ref
}

func SanitizeIdentityText(value string, maxBytes int) string {
	if value == "" {
		return ""
	}
	value = strings.ToValidUTF8(value, "")
	var b strings.Builder
	b.Grow(len(value))
	pendingSpace := false
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			pendingSpace = b.Len() > 0
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) <= maxBytes {
		return out
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return strings.TrimRight(out[:cut], " ")
}

// ADR-0097
func (b TelemetryBatch) WithoutInvalidRecords() (TelemetryBatch, []error) {
	if b.Kind == KindHeartbeat {
		return b, nil
	}
	var dropped []error
	empty := b
	empty.Counters, empty.Supplies, empty.Statuses = nil, nil, nil
	empty.Alerts, empty.Capabilities, empty.ShadowCounters = nil, nil, nil
	b.Counters = keepValid(b.Counters, &dropped, empty, func(one *TelemetryBatch, r CounterReading) {
		one.Counters = []CounterReading{r}
	})
	b.Supplies = keepValidSupplySnapshots(b.Supplies, &dropped, empty)
	b.Statuses = keepValid(b.Statuses, &dropped, empty, func(one *TelemetryBatch, r DeviceStatus) {
		one.Statuses = []DeviceStatus{r}
	})
	b.Alerts = keepValid(b.Alerts, &dropped, empty, func(one *TelemetryBatch, r DeviceAlert) {
		one.Alerts = []DeviceAlert{r}
	})
	b.Capabilities = keepValid(b.Capabilities, &dropped, empty, func(one *TelemetryBatch, r CapabilityReading) {
		one.Capabilities = []CapabilityReading{r}
	})
	b.ShadowCounters = keepValid(b.ShadowCounters, &dropped, empty, func(one *TelemetryBatch, r ShadowCounterReading) {
		one.ShadowCounters = []ShadowCounterReading{r}
	})
	return b, dropped
}

// ADR-0097
func keepValidSupplySnapshots(records []SupplyReading, dropped *[]error, empty TelemetryBatch) []SupplyReading {
	if len(records) == 0 {
		return records
	}
	groups := make(map[string][]SupplyReading)
	var serials []string
	for _, record := range records {
		if _, seen := groups[record.Device.Serial]; !seen {
			serials = append(serials, record.Device.Serial)
		}
		groups[record.Device.Serial] = append(groups[record.Device.Serial], record)
	}
	invalid := make(map[string]bool)
	for _, serial := range serials {
		one := empty
		one.Supplies = groups[serial]
		if err := one.Validate(); err != nil {
			*dropped = append(*dropped, err)
			invalid[serial] = true
		}
	}
	kept := records[:0:0]
	for _, record := range records {
		if !invalid[record.Device.Serial] {
			kept = append(kept, record)
		}
	}
	return kept
}

func keepValid[T any](records []T, dropped *[]error, empty TelemetryBatch, set func(*TelemetryBatch, T)) []T {
	if len(records) == 0 {
		return records
	}
	kept := records[:0:0]
	for _, record := range records {
		one := empty
		set(&one, record)
		if err := one.Validate(); err != nil {
			*dropped = append(*dropped, err)
			continue
		}
		kept = append(kept, record)
	}
	return kept
}
