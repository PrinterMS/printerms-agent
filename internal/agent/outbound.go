package agent

import (
	"fmt"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

// ADR-0646 ADR-0649
func outboundBatch(batch proto.TelemetryBatch, reportAddress bool) proto.TelemetryBatch {
	ref := func(device proto.DeviceRef) proto.DeviceRef {
		if !reportAddress {
			device.IPAddress = ""
		}
		return device
	}
	if !reportAddress {
		batch.Counters = mapRecords(batch.Counters, func(r proto.CounterReading) proto.CounterReading { r.Device = ref(r.Device); return r })
		batch.Capabilities = mapRecords(batch.Capabilities, func(r proto.CapabilityReading) proto.CapabilityReading { r.Device = ref(r.Device); return r })
		batch.ShadowCounters = mapRecords(batch.ShadowCounters, func(r proto.ShadowCounterReading) proto.ShadowCounterReading {
			r.Device = ref(r.Device)
			return r
		})
		batch.Evidence = mapRecords(batch.Evidence, withoutEvidenceAddress)
	}
	names := map[string]int{}
	batch.Supplies = mapRecords(batch.Supplies, func(r proto.SupplyReading) proto.SupplyReading {
		r.Device = ref(r.Device)
		masked, _ := boundary.Mask(r.SupplyName)
		if masked != r.SupplyName {
			identity := strings.ToLower(r.Device.Serial + "\x00" + r.SupplyClass + "\x00" + r.Color + "\x00" + masked)
			names[identity]++
			if n := names[identity]; n > 1 {
				masked = fmt.Sprintf("%s (%d)", masked, n)
			}
		}
		r.SupplyName = masked
		return r
	})
	batch.Statuses = mapRecords(batch.Statuses, func(r proto.DeviceStatus) proto.DeviceStatus {
		r.Device = ref(r.Device)
		r.Detail, _ = boundary.MaskAlert(r.Detail)
		r.Alerts = mapRecords(r.Alerts, func(alert proto.StatusAlert) proto.StatusAlert {
			alert.Description, _ = boundary.MaskAlert(alert.Description)
			return alert
		})
		return r
	})
	batch.Alerts = mapRecords(batch.Alerts, func(r proto.DeviceAlert) proto.DeviceAlert {
		r.Device = ref(r.Device)
		r.Description, _ = boundary.MaskAlert(r.Description)
		return r
	})
	return batch
}

func mapRecords[T any](records []T, change func(T) T) []T {
	if records == nil {
		return nil
	}
	out := make([]T, len(records))
	for i, record := range records {
		out[i] = change(record)
	}
	return out
}
