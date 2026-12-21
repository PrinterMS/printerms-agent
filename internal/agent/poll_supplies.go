package agent

import (
	"context"
	"log/slog"
	"sync"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0080
func (a *Agent) pollSupplies(ctx context.Context) {
	if a.currentRole() == roleStandby || !a.collectionEnabled(tierSupplies) {
		return
	}
	interval := a.effectiveInterval(tierSupplies)
	force := interval >= 24*time.Hour
	a.pollSpread(ctx, a.snapshotDevices(), interval, func(ctx context.Context, group []*device) {
		if a.currentRole() == roleStandby || !a.collectionEnabled(tierSupplies) {
			return
		}
		markSupplyCatchupPending(group)
		a.persistKnownDevices()
		a.pollSuppliesFor(ctx, group, force)
	})
}

func markSupplyCatchupPending(devs []*device) {
	for _, d := range devs {
		d.stateMu.Lock()
		d.markSupplyCatchupLocked()
		d.stateMu.Unlock()
	}
}

func (a *Agent) pollSuppliesFor(ctx context.Context, devs []*device, force bool) []string {
	if !a.collectionEnabled(tierSupplies) {
		return nil
	}
	sink := supplyPollSink{now: time.Now().UTC()}
	now := sink.now
	results := pollEach(ctx, devs, func(registered *device) (supplyPollResult, bool) {
		return a.collectDeviceSupplies(ctx, registered, force, &sink)
	})
	var answered []string
	for len(results) > 0 {
		count := 0
		end := 0
		for end < len(results) && count+len(results[end].readings) <= proto.MaxBatchDevices {
			count += len(results[end].readings)
			end++
		}
		if end == 0 {
			a.log.Error("one device exceeds supply batch limit; retaining prior snapshot",
				slog.String("serial", results[0].device.serial), slog.Int("supplies", len(results[0].readings)))
			results = results[1:]
			continue
		}
		part := results[:end]
		readings := make([]proto.SupplyReading, 0, count)
		for i := range part {
			readings = append(readings, part[i].readings...)
		}
		if a.enqueue(proto.TelemetryBatch{Kind: proto.KindSupplies, BatchID: a.newBatchID(), CapturedAt: now, Supplies: readings}) {
			sentAt := time.Now()
			for i := range part {
				r := &part[i]
				key := deviceKey(r.device.manufacturer, r.device.serial)
				polled := r.device.supplyCatchupGen
				r.device.update(func(d *device) {
					d.clearSupplyCatchupLocked(polled)
					d.lastSupplyAt = now
					d.lastSupplyFP, d.lastSupplySent = r.fp, sentAt
				})
				answered = append(answered, key)
			}
		}
		results = results[end:]
	}
	a.enqueueCapabilities(sink.capabilities)
	if len(answered) > 0 {
		a.persistKnownDevices()
	}
	return answered
}

func snmpSupplyReadings(ref proto.DeviceRef, capturedAt time.Time, supplies []snmp.Supply) []proto.SupplyReading {
	readings := make([]proto.SupplyReading, 0, len(supplies))
	for _, supply := range supplies {
		readings = append(readings, proto.SupplyReading{
			Device: ref, CapturedAt: capturedAt, SupplyName: supply.Description, SupplyClass: supply.Class,
			Color: supply.Color, LevelPct: supply.Pct, LevelRaw: supply.LevelRaw,
			MaxCapacity: supply.MaxCapacity, Unit: supply.Unit, Status: supply.Status,
		})
	}
	return readings
}

func ippSupplyReadings(ref proto.DeviceRef, capturedAt time.Time, supplies []printeripp.Supply) []proto.SupplyReading {
	readings := make([]proto.SupplyReading, 0, len(supplies))
	for _, supply := range supplies {
		readings = append(readings, proto.SupplyReading{
			Device: ref, CapturedAt: capturedAt, SupplyName: supply.Name, SupplyClass: supply.Class,
			Color: supply.Color, LevelPct: supply.Pct, LevelRaw: supply.LevelRaw,
			MaxCapacity: supply.MaxCapacity, Unit: supply.Unit, Status: supply.Status,
		})
	}
	return readings
}

func supplySnapshotHasTonerLevel(readings []proto.SupplyReading) bool {
	for i := range readings {
		reading := &readings[i]
		if reading.SupplyClass != "" && reading.SupplyClass != "toner" {
			continue
		}
		if reading.LevelPct != nil {
			return true
		}
		switch reading.Status {
		case "ok", "low", "out", "some":
			return true
		}
	}
	return false
}

func supplySnapshotIsQueueable(readings []proto.SupplyReading) bool {
	if len(readings) == 0 {
		return false
	}
	return (proto.TelemetryBatch{
		BatchID: "supply-validation", Kind: proto.KindSupplies,
		CapturedAt: readings[0].CapturedAt, Supplies: readings,
	}).Validate() == nil
}

type supplyPollResult struct {
	device   *device
	readings []proto.SupplyReading
	fp       string
}

type supplyPollSink struct {
	now          time.Time
	mu           sync.Mutex
	capabilities []capabilityObservation
}

// ADR-0080
func (a *Agent) collectDeviceSupplies(ctx context.Context, registered *device, force bool, sink *supplyPollSink) (supplyPollResult, bool) {
	now := sink.now
	poll, ok := a.openDevicePoll(ctx, registered)
	if !ok {
		return supplyPollResult{}, false
	}
	defer poll.release()
	d := poll.dev
	ctx, plan := poll.ctx, poll.plan
	var supplies []snmp.Supply
	var source snmp.SupplyCollectionSource
	ippIdentityProven, snmpIdentityProven := poll.ippIdentityProven, poll.snmpIdentityProven
	var ippSnapshot printeripp.Snapshot
	ippAvailable := false
	collectionErr := poll.snmpErr
	if poll.sess != nil {
		colorMode := snmp.DeviceColorModeUnknown
		if plan.totalIsMono {
			colorMode = snmp.DeviceColorModeMonochromeCertified
		}
		supplies, source, collectionErr = snmp.CollectSuppliesWithDefinitionsAndColorMode(
			poll.sess, d.manufacturer, plan.tonerStrategy, plan.scalarToners, plan.indexedToner, colorMode,
		)
		if collectionErr != nil && ctx.Err() == nil {
			a.log.Warn("supply collection failed",
				slog.String("serial", d.serial), slog.String("model", d.model),
				slog.String("host", d.host), slog.String("error", collectionErr.Error()))
		}
	}

	ref := d.ref()
	snmpBatch := snmpSupplyReadings(ref, now, supplies)
	snmpSnapshotUsable := collectionErr == nil && supplySnapshotIsQueueable(snmpBatch)
	// ADR-0080
	snmpTonerLevelKnown := snmpSnapshotUsable && supplySnapshotHasTonerLevel(snmpBatch)
	// ADR-0080
	ippSuppliesAttempted := !snmpTonerLevelKnown
	if ippSuppliesAttempted {
		if snapshot, queryErr := a.queryIPP(ctx, d, a.ippTargetSuppliesFn); queryErr == nil {
			ippSnapshot, ippAvailable = snapshot, true
		}
	}
	if !snmpIdentityProven && !ippIdentityProven && !ippAvailable {
		return supplyPollResult{}, false
	}
	ippBatch := ippSupplyReadings(ref, now, ippSnapshot.Supplies)
	ippSnapshotUsable := ippAvailable && supplySnapshotIsQueueable(ippBatch)
	// ADR-0080
	ippSuppliesUsed := ippSuppliesAttempted && ippSnapshotUsable &&
		(!snmpSnapshotUsable || supplySnapshotHasTonerLevel(ippBatch))
	d.update(func(d *device) { d.lastSeenAt = now })
	capability := tonerCapability(d, supplies, source, collectionErr, now)
	capability.DefinitionVersion = plan.definitionVersion
	if ippSuppliesAttempted && ippAvailable && (!snmpSnapshotUsable || ippSuppliesUsed) {
		capability = tonerIPPCapability(d, ippSnapshot, now)
	}
	if observation, ok := pendingCapabilityLocked(d, capability); ok {
		sink.mu.Lock()
		sink.capabilities = append(sink.capabilities, observation)
		sink.mu.Unlock()
	}
	if !ippSuppliesUsed && !snmpSnapshotUsable {
		return supplyPollResult{}, false
	}
	batch := snmpBatch
	if ippSuppliesUsed {
		batch = ippBatch
	}
	fp := fingerprintSupplies(batch)
	if !force && fp == d.lastSupplyFP && time.Since(d.lastSupplySent) < suppliesResendInterval {
		return supplyPollResult{}, false
	}
	return supplyPollResult{device: d, readings: batch, fp: fp}, true
}
