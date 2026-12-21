package agent

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0089
func (a *Agent) refreshShadowDefinitions(ctx context.Context, expectedDigest string) {
	if a.shadowDefinitions == nil {
		return
	}
	fetch := a.client.FetchShadowModelDefinitions
	if a.shadowDefinitions.Hybrid() {
		fetch = a.client.FetchShadowModelDefinitionsV2
	}
	a.refreshDefinitionChannel(ctx, expectedDigest, a.shadowDefinitions, fetch, definitionChannelLogs{
		fetchFailed:  "shadow model definition refresh failed",
		verifyFailed: "shadow model definition verification failed",
		activated:    "signed shadow model definitions activated for evaluation",
	})
}

// ADR-0089
func (a *Agent) shadowSelectionFor(d *device) (modeldefs.Selection, bool) {
	if a.shadowDefinitions == nil {
		return modeldefs.Selection{}, false
	}
	selection, matched, err := a.shadowDefinitions.Resolve(modeldefs.Identity{
		Manufacturer: d.manufacturer, Model: d.model, Firmware: d.firmware, SysObjectID: d.sysObjectID, SysDescr: d.sysDescr,
	})
	if err != nil {
		a.log.Warn("ambiguous shadow model definition ignored", slog.String("model", d.model), slog.String("error", err.Error()))
		return modeldefs.Selection{}, false
	}
	return selection, matched
}

// ADR-0089
func (a *Agent) readShadowCounters(
	sess snmp.Session, d *device, baseline snmp.Counters, capturedAt time.Time,
) (proto.ShadowCounterReading, bool) {
	selection, ok := a.shadowSelectionFor(d)
	if !ok {
		return proto.ShadowCounterReading{}, false
	}
	d.update(func(d *device) { d.lastShadowAt = capturedAt })
	return shadowCounterReading(sess, d, baseline, selection, capturedAt)
}

// ADR-0089
func shadowCounterReading(
	sess snmp.Session, d *device, baseline snmp.Counters, selection modeldefs.Selection, capturedAt time.Time,
) (proto.ShadowCounterReading, bool) {
	vendor, hasVendor := snmp.CollectVendorCountersWithDefinitions(
		sess, d.manufacturer, selection.CounterStrategy, selection.ScalarCounter, selection.IndexedCounter,
	)
	total := selectCounterTotal(baseline, vendor, hasVendor, selection.TotalIsMono)
	reading := proto.ShadowCounterReading{
		Device: d.ref(), CapturedAt: capturedAt, DefinitionID: selection.DefinitionID, BundleVersion: selection.BundleVersion,
	}
	if total.total != nil && total.unit == proto.CounterUnitImpressions {
		reading.Total = total.total
		reading.TotalIsMono = selection.TotalIsMono
	}
	if hasVendor {
		split := counterSplitForReading(total.total, total.unit, vendor)
		reading.Mono, reading.Color, reading.HasSplit = split.mono, split.color, split.reported
		if reading.HasSplit {
			reading.TotalIsMono = false
		}
	}
	if reading.Total == nil && reading.Mono == nil && reading.Color == nil {
		return proto.ShadowCounterReading{}, false
	}
	return reading, true
}

// ADR-0089
func (a *Agent) enqueueShadowCounters(readings []proto.ShadowCounterReading) {
	now := time.Now().UTC()
	for part := range slices.Chunk(readings, proto.MaxBatchDevices) {
		a.enqueue(proto.TelemetryBatch{Kind: proto.KindShadowCounters, BatchID: a.newBatchID(), CapturedAt: now, ShadowCounters: part})
	}
}
