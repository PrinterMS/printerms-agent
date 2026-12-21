package agent

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/meterstate"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func (a *Agent) pollCounters(ctx context.Context) {
	if a.currentRole() == roleStandby || !a.countersOrEvidence() {
		return
	}
	a.pollSpread(ctx, a.snapshotDevices(), a.effectiveInterval(tierCounters), func(ctx context.Context, group []*device) {
		if a.currentRole() == roleStandby || !a.countersOrEvidence() {
			return
		}
		if a.collectionEnabled(tierCounters) {
			markCounterCatchupPending(group)
			a.persistKnownDevices()
		}
		a.pollCountersFor(ctx, group, false)
	})
}

func (a *Agent) pollCountersNow(ctx context.Context) {
	if a.currentRole() == roleStandby || !a.countersOrEvidence() {
		return
	}
	devs := a.snapshotDevices()
	if a.collectionEnabled(tierCounters) {
		markCounterCatchupPending(devs)
		a.persistKnownDevices()
	}
	a.pollCountersFor(ctx, devs, true)
}

func (a *Agent) countersOrEvidence() bool {
	return a.collectionEnabled(tierCounters) || a.evidenceOn()
}

func markCounterCatchupPending(devs []*device) {
	for _, d := range devs {
		d.stateMu.Lock()
		d.markCounterCatchupLocked()
		d.stateMu.Unlock()
	}
}

// ADR-0081
func (a *Agent) verifyIdentity(sess snmp.Session, d *device, plan collectorPlan) bool {
	return a.proveIdentity(sess, d, plan) == identityProven
}

type identityProof int

const (
	identityProven identityProof = iota
	identityMismatch
	identityUnreadable
)

const (
	serialSourceUnknown uint8 = iota
	serialSourcePrtGeneral
	serialSourceStandardWalk
	serialSourceVendorOIDs
	serialSourceDefinitionOIDs
	serialSourceCount
)

// ADR-0081
func (a *Agent) proveIdentity(sess snmp.Session, d *device, plan collectorPlan) identityProof {
	tracked := &errorTrackingSession{Session: sess}
	lookup := func(source uint8) string {
		switch source {
		case serialSourcePrtGeneral:
			return snmp.CollectDefinedSerial(tracked, []string{snmp.OIDPrtGeneralSerialNumber})
		case serialSourceStandardWalk:
			return snmp.CollectStandardSerial(tracked)
		case serialSourceVendorOIDs:
			return snmp.CollectDefinedSerial(tracked, snmp.VendorSerialOIDs(d.manufacturer))
		case serialSourceDefinitionOIDs:
			return snmp.CollectDefinedSerial(tracked, plan.serialOIDs)
		}
		return ""
	}
	order := make([]uint8, 0, serialSourceCount)
	if d.serialSource > serialSourceUnknown && d.serialSource < serialSourceCount {
		order = append(order, d.serialSource)
	}
	for source := serialSourcePrtGeneral; source < serialSourceCount; source++ {
		if source != d.serialSource {
			order = append(order, source)
		}
	}
	got := ""
	for _, source := range order {
		if got = lookup(source); got != "" {
			if got == d.serial {
				d.update(func(d *device) { d.serialSource = source })
			}
			break
		}
		if tracked.silent() {
			break
		}
	}
	if got == "" {
		a.log.Warn("printer identity could not be re-proven at polled address; skipping",
			slog.String("expected", d.serial), slog.String("host", d.host))
		return identityUnreadable
	}
	if got != d.serial {
		a.log.Warn("serial mismatch at polled address; skipping to avoid mis-attribution",
			slog.String("expected", d.serial), slog.String("got", got), slog.String("host", d.host))
		return identityMismatch
	}
	return identityProven
}

type errorTrackingSession struct {
	snmp.Session
	lastErr error
}

func (s *errorTrackingSession) Get(oids []string) ([]snmp.PDU, error) {
	pdus, err := s.Session.Get(oids)
	s.lastErr = err
	return pdus, err
}

func (s *errorTrackingSession) Walk(rootOID string) ([]snmp.PDU, error) {
	pdus, err := s.Session.Walk(rootOID)
	s.lastErr = err
	return pdus, err
}

func (s *errorTrackingSession) silent() bool {
	return s.lastErr != nil && (errors.Is(s.lastErr, snmp.ErrNoResponse) ||
		errors.Is(s.lastErr, context.Canceled) || errors.Is(s.lastErr, context.DeadlineExceeded))
}

// ADR-0081 ADR-0649
func (a *Agent) pollCountersFor(ctx context.Context, devs []*device, force bool) []string {
	defer a.startEvidence(ctx, devs, force)
	if !a.collectionEnabled(tierCounters) {
		return nil
	}
	suppressed := a.legacyCountersSuppressed()
	var sink counterPollSink
	results := pollEach(ctx, devs, func(registered *device) (counterPollResult, bool) {
		return a.collectDeviceCounters(ctx, registered, force, &sink)
	})
	var answered []string
	freshTotals := map[string]resetstate.Baseline{}
	now := time.Now().UTC()
	for part := range slices.Chunk(results, proto.MaxBatchDevices) {
		readings := make([]proto.CounterReading, 0, len(part))
		for i := range part {
			readings = append(readings, part[i].reading)
		}
		if !suppressed && !a.enqueue(proto.TelemetryBatch{Kind: proto.KindCounters, BatchID: a.newBatchID(), CapturedAt: now, Counters: readings}) {
			continue
		}
		for i := range part {
			r := &part[i]
			key := deviceKey(r.device.manufacturer, r.device.serial)
			if applyCounterWriteBack(r) && r.reading.Total != nil {
				freshTotals[key] = resetstate.Baseline{Total: *r.reading.Total, Unit: r.reading.TotalUnit, WrapBits: r.wrapBits}
			}
			answered = append(answered, key)
		}
	}
	a.persistBaselines(freshTotals)
	a.persistMeterMemory()
	a.enqueueShadowCounters(sink.shadowReadings)
	a.enqueueCapabilities(sink.capabilities)
	if len(answered) > 0 {
		a.persistKnownDevices()
	}
	return answered
}

type validatedCounterSplit struct {
	mono         *int64
	color        *int64
	reported     bool
	inconsistent bool
	sum          int64
}

type counterPollResult struct {
	device   *device
	reading  proto.CounterReading
	wrapBits uint8
	fp       string
}

// ADR-0081
func applyCounterWriteBack(r *counterPollResult) bool {
	applied := false
	polled := r.device.counterCatchupGen
	now := time.Now()
	r.device.update(func(d *device) {
		d.clearCounterCatchupLocked(polled)
		applied = !r.reading.CapturedAt.Before(d.lastCounterAt) || d.lastCounterAt.After(now)
		if !applied {
			return
		}
		d.lastCounterAt = r.reading.CapturedAt
		d.lastCounterFP, d.lastCounterSent = r.fp, r.reading.CapturedAt
		if r.reading.Total != nil {
			d.lastTotal = r.reading.Total
			d.lastTotalUnit = r.reading.TotalUnit
			d.lastTotalWrapBits = r.wrapBits
		}
	})
	return applied
}

type counterPollSink struct {
	mu             sync.Mutex
	capabilities   []capabilityObservation
	shadowReadings []proto.ShadowCounterReading
}

// ADR-0065 ADR-0071
func (a *Agent) collectDeviceCounters(ctx context.Context, registered *device, force bool, sink *counterPollSink) (counterPollResult, bool) {
	poll, ok := a.openDevicePoll(ctx, registered)
	if !ok {
		return counterPollResult{}, false
	}
	defer poll.release()
	d := poll.dev
	ctx, plan, capturedAt := poll.ctx, poll.plan, poll.startedAt
	var baseline snmp.Counters
	baselineErr := poll.snmpErr
	var vendor snmp.VendorCounters
	var hasVendor bool
	monochromeEngine := false
	ippIdentityProven, snmpIdentityProven := poll.ippIdentityProven, poll.snmpIdentityProven
	var ippSnapshot printeripp.Snapshot
	ippAvailable := false
	if sess := poll.sess; sess != nil {
		baseline, baselineErr = snmp.CollectCounters(sess)
		vendor, hasVendor = snmp.CollectVendorCountersWithDefinitions(
			sess, d.manufacturer, plan.counterStrategy, plan.scalarCounter, plan.indexedCounter,
		)
		if hasVendor && vendor.Mono != nil && noColorPages(vendor) {
			monochromeEngine = snmp.ProvenMonochromeEngine(sess)
		}
		if shadowReadDue(d.lastShadowAt, capturedAt, force) {
			if shadow, ok := a.readShadowCounters(sess, d, baseline, capturedAt); ok {
				sink.mu.Lock()
				sink.shadowReadings = append(sink.shadowReadings, shadow)
				sink.mu.Unlock()
			}
		}
	}
	key := deviceKey(d.manufacturer, d.serial)
	memory := a.meterMemoryFor(key, plan.counterRule())
	observed, packRead := vendor, hasVendor
	if hasVendor {
		vendor = guardRememberedScan(memory, vendor)
	}
	totalBillsAsMono := (plan.totalIsMono || plan.mapTotalToMono) && !memory.Color && !vendor.ColorObserved()
	meterMissing := !totalBillsAsMono && splitMissing(memory, vendor)
	if meterMissing {
		vendor.Mono, vendor.Color, vendor.SplitWithheld = nil, nil, true
		vendor.ColorWithheld = vendor.ColorWithheld || memory.Color
		hasVendor = true
	}
	selection := selectCounterTotal(baseline, vendor, hasVendor, plan.totalIsMono)
	total, totalUnit, totalWrapBits := selection.total, selection.unit, selection.wrapBits
	totalSource := selection.source
	ippCounterAttempted := ippTotalAllowed(memory, total, totalUnit, vendor, hasVendor, plan.totalIsMono)
	ippCounterUsed := false
	if ippCounterAttempted {
		if snapshot, queryErr := a.queryIPP(ctx, d, a.ippTargetCounterFn); queryErr == nil {
			ippSnapshot, ippAvailable = snapshot, true
		}
		if ippAvailable && ippSnapshot.Counter != nil {
			total = ippSnapshot.Counter
			totalUnit = proto.CounterUnitImpressions
			totalWrapBits = 0
			totalSource = meterstate.TotalIPP
			ippCounterUsed = true
		}
	}
	if !snmpIdentityProven && !ippIdentityProven && !ippAvailable {
		return counterPollResult{}, false
	}
	d.update(func(d *device) { d.lastSeenAt = capturedAt })
	a.rememberMeters(key, learnMeters(memory, observed, packRead, total, totalUnit, totalSource))
	totalWithheld := total != nil && memory.TotalSource != "" && totalSource != memory.TotalSource
	if totalWithheld {
		total, totalUnit, totalWrapBits = nil, "", 0
	}
	certifiedMonochromeTotal := plan.mapTotalToMono && !vendor.ColorObserved()
	if certifiedMonochromeTotal && total == nil && memory.TotalSource != "" {
		meterMissing = true
	}
	capability := counterCapability(
		d, baseline, baselineErr, vendor, hasVendor, total, totalUnit,
		certifiedMonochromeTotal || monochromeEngine || signedTotalBillsAsMono(plan, total, totalUnit, vendor), capturedAt,
	)
	capability.DefinitionVersion = plan.definitionVersion
	if ippCounterUsed {
		capability = counterIPPCapability(d, ippSnapshot, capturedAt)
	}
	if meterMissing || totalWithheld {
		capability = newCapabilityReading(d, proto.CapabilityMetricCounter, proto.CapabilityStateError,
			proto.CapabilitySourceNone, proto.CapabilityReasonCollectionError, capturedAt)
		capability.DefinitionVersion = plan.definitionVersion
	}
	if observation, ok := pendingCapabilityLocked(d, capability); ok {
		sink.mu.Lock()
		sink.capabilities = append(sink.capabilities, observation)
		sink.mu.Unlock()
	}
	if meterMissing {
		a.log.Warn("printer did not show a remembered counter meter; reading withheld",
			slog.String("serial", d.serial), slog.String("host", d.host))
		return counterPollResult{}, false
	}
	if totalWithheld {
		a.log.Warn("printer total came from another source than before; total withheld",
			slog.String("serial", d.serial), slog.String("host", d.host))
	}
	if total == nil && (!hasVendor || (!vendor.HasSplit() && vendor.Scan == nil)) {
		return counterPollResult{}, false
	}
	total = extendCounter32(d.lastTotal, d.lastTotalUnit, d.lastTotalWrapBits, total, totalUnit, totalWrapBits)
	reset := detectReset(d.lastTotal, d.lastTotalUnit, total, totalUnit)

	r := a.buildCounterReading(d, plan, capturedAt, baseline, vendor, hasVendor, total, totalUnit, reset,
		certifiedMonochromeTotal, monochromeEngine)
	fp := fingerprintCounters(r)
	if !force && fp != "" && fp == d.lastCounterFP && !counterKeepaliveDue(d.lastCounterSent, capturedAt) {
		polled := d.counterCatchupGen
		d.update(func(d *device) {
			d.clearCounterCatchupLocked(polled)
			d.lastCounterAt = capturedAt
		})
		return counterPollResult{}, false
	}
	return counterPollResult{device: d, reading: r, wrapBits: totalWrapBits, fp: fp}, true
}

// ADR-0065
func noColorPages(vendor snmp.VendorCounters) bool {
	return !vendor.ColorWithheld && (vendor.Color == nil || *vendor.Color == 0)
}

func counterSplitForReading(total *int64, totalUnit string, vendor snmp.VendorCounters) validatedCounterSplit {
	result := validatedCounterSplit{mono: vendor.Mono, color: vendor.Color, reported: vendor.SplitReported()}
	if !vendor.HasSplit() || total == nil || totalUnit != proto.CounterUnitImpressions {
		return result
	}
	for _, value := range []*int64{vendor.Mono, vendor.Color} {
		if value == nil {
			continue
		}
		if *value > math.MaxInt64-result.sum {
			result.mono, result.color, result.inconsistent = nil, nil, true
			return result
		}
		result.sum += *value
	}
	if result.sum != *total && !unsplitShortfallAllowed(*total, vendor) {
		result.mono, result.color, result.inconsistent = nil, nil, true
	}
	return result
}

const (
	unsplitShortfallMinPages = 200
	unsplitShortfallDivisor  = 200
)

// ADR-0081
func unsplitShortfallAllowed(total int64, vendor snmp.VendorCounters) bool {
	if !vendor.TotalIncludesUnsplitPages || vendor.Mono == nil || vendor.Color == nil {
		return false
	}
	sum := *vendor.Mono + *vendor.Color
	if sum > total {
		return false
	}
	return total-sum <= max(unsplitShortfallMinPages, total/unsplitShortfallDivisor)
}

// ADR-0081
func (a *Agent) persistBaselines(fresh map[string]resetstate.Baseline) {
	if len(fresh) == 0 || a.cfg == nil {
		return
	}
	a.baselineStateMu.Lock()
	defer a.baselineStateMu.Unlock()
	a.mu.Lock()
	if a.baselines == nil {
		a.baselines = map[string]resetstate.Baseline{}
	}
	for key, baseline := range fresh {
		a.baselines[key] = baseline
		if _, serial, scoped := strings.Cut(key, "\x00"); scoped {
			delete(a.baselines, serial)
		}
	}
	snapshot := maps.Clone(a.baselines)
	a.mu.Unlock()
	if err := a.cfg.SaveResetBaselines(snapshot); err != nil {
		a.log.Warn("persist reset baselines failed", slog.String("error", err.Error()))
	}
}

func detectReset(last *int64, lastUnit string, current *int64, currentUnit string) bool {
	return last != nil && current != nil && lastUnit != "" && lastUnit == currentUnit && *current < *last
}

const (
	counter32Modulus = int64(1 << 32)
	counter32High    = int64(0xf0000000)
	counter32Low     = int64(0x0fffffff)
)

// ADR-0081
func extendCounter32(last *int64, lastUnit string, lastWrapBits uint8, current *int64, currentUnit string, currentWrapBits uint8) *int64 {
	if last == nil || current == nil || lastWrapBits != 32 || currentWrapBits != 32 ||
		lastUnit == "" || lastUnit != currentUnit || *last < 0 || *current < 0 || *current >= counter32Modulus {
		return current
	}
	epoch, previousRaw := *last/counter32Modulus, *last%counter32Modulus
	if *current < previousRaw {
		if previousRaw < counter32High || *current > counter32Low {
			return current
		}
		epoch++
	}
	if epoch > (math.MaxInt64-*current)/counter32Modulus {
		return current
	}
	extended := epoch*counter32Modulus + *current
	return &extended
}

// ADR-0065
func (a *Agent) buildCounterReading(d *device, plan collectorPlan, capturedAt time.Time, baseline snmp.Counters,
	vendor snmp.VendorCounters, hasVendor bool, total *int64, totalUnit string, reset, certifiedMonochromeTotal,
	provenMonochromeEngine bool) proto.CounterReading {
	r := proto.CounterReading{
		Device: d.ref(), CapturedAt: capturedAt, Total: total, TotalUnit: totalUnit,
		UptimeSec:     baseline.UptimeSec,
		ResetDetected: reset, TotalIsMono: plan.totalIsMono && total != nil && totalUnit == proto.CounterUnitImpressions,
		CounterRule: plan.counterRule(),
	}
	if certifiedMonochromeTotal && total != nil {
		r.Mono, r.Scan = total, vendor.Scan
		r.Color, r.HasSplit = nil, false
	} else if hasVendor {
		readingVendor := vendor
		if plan.totalIsMono && !vendor.ColorObserved() {
			readingVendor.Mono, readingVendor.SplitWithheld = nil, false
		}
		split := counterSplitForReading(total, totalUnit, readingVendor)
		switch {
		case split.inconsistent && provenMonochromeEngine && noColorPages(readingVendor):
			a.log.Info("monochrome engine's B&W meter disagrees with total; billing the total as B&W",
				slog.String("serial", d.serial), slog.Int64("total", *total), slog.Int64("splitSum", split.sum))
			split.mono, split.color = total, readingVendor.Color
		case split.inconsistent:
			a.log.Warn("vendor counter split disagrees with total; omitting split fail-closed",
				slog.String("serial", d.serial), slog.Int64("total", *total), slog.Int64("splitSum", split.sum))
		}
		r.Mono, r.Color, r.Scan = split.mono, split.color, vendor.Scan
		r.HasSplit = split.reported
		if r.HasSplit {
			r.TotalIsMono = false
		}
	}
	return r
}
