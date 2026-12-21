package agent

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0073 ADR-0075
type device struct {
	ioMu    sync.Mutex
	stateMu sync.Mutex
	origin  *device

	serial                string
	host                  string
	version               snmp.Version
	community             string
	snmpAvailable         bool
	identitySource        string
	ippTarget             printeripp.Target
	manufacturer          string
	model                 string
	sysObjectID           string
	sysDescr              string
	firmware              string
	lastSeenAt            time.Time
	lastCounterAt         time.Time
	lastSupplyAt          time.Time
	lastTotal             *int64
	lastTotalUnit         string
	lastTotalWrapBits     uint8
	primed                bool
	priming               bool
	lastCounterFP         string
	lastCounterSent       time.Time
	lastStatusFP          string
	lastStatusSent        time.Time
	lastSupplyFP          string
	lastSupplySent        time.Time
	lastShadowAt          time.Time
	lastCapabilityFP      map[string]string
	lastCapabilitySent    map[string]time.Time
	counterCatchupPending bool
	supplyCatchupPending  bool
	counterCatchupGen     uint64
	supplyCatchupGen      uint64
	ippRetryAfter         time.Time
	serialSource          uint8
}

// ADR-0073
func (d *device) pollCopy() *device {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	return &device{
		origin: d,
		serial: d.serial, host: d.host, version: d.version, community: d.community,
		snmpAvailable: d.snmpAvailable, identitySource: d.identitySource, ippTarget: d.ippTarget,
		manufacturer: d.manufacturer, model: d.model, sysObjectID: d.sysObjectID, sysDescr: d.sysDescr,
		firmware:   d.firmware,
		lastSeenAt: d.lastSeenAt, lastCounterAt: d.lastCounterAt, lastSupplyAt: d.lastSupplyAt,
		lastTotal: d.lastTotal, lastTotalUnit: d.lastTotalUnit, lastTotalWrapBits: d.lastTotalWrapBits,
		primed: d.primed, priming: d.priming,
		lastCounterFP: d.lastCounterFP, lastCounterSent: d.lastCounterSent,
		lastStatusFP: d.lastStatusFP, lastStatusSent: d.lastStatusSent,
		lastSupplyFP: d.lastSupplyFP, lastSupplySent: d.lastSupplySent,
		lastShadowAt:          d.lastShadowAt,
		lastCapabilityFP:      maps.Clone(d.lastCapabilityFP),
		lastCapabilitySent:    maps.Clone(d.lastCapabilitySent),
		counterCatchupPending: d.counterCatchupPending, supplyCatchupPending: d.supplyCatchupPending,
		counterCatchupGen: d.counterCatchupGen, supplyCatchupGen: d.supplyCatchupGen,
		ippRetryAfter: d.ippRetryAfter, serialSource: d.serialSource,
	}
}

// ADR-0075
func (d *device) markCounterCatchupLocked() {
	d.counterCatchupPending = true
	d.counterCatchupGen++
}

// ADR-0075
func (d *device) markSupplyCatchupLocked() {
	d.supplyCatchupPending = true
	d.supplyCatchupGen++
}

// ADR-0075
func (d *device) clearCounterCatchupLocked(polled uint64) {
	if d.counterCatchupGen == polled {
		d.counterCatchupPending = false
	}
}

// ADR-0075
func (d *device) clearSupplyCatchupLocked(polled uint64) {
	if d.supplyCatchupGen == polled {
		d.supplyCatchupPending = false
	}
}

// ADR-0073
func (d *device) update(fn func(*device)) {
	if d.origin != nil {
		fn(d)
		d = d.origin
	}
	d.stateMu.Lock()
	fn(d)
	d.stateMu.Unlock()
}

// ADR-0073
func (d *device) view(fn func(*device)) {
	if d.origin != nil {
		fn(d)
		return
	}
	d.stateMu.Lock()
	fn(d)
	d.stateMu.Unlock()
}

func (d *device) key() (key string) {
	d.view(func(d *device) { key = deviceKey(d.manufacturer, d.serial) })
	return key
}

const (
	// ADR-0072
	statusResendInterval = time.Hour
	// ADR-0072
	suppliesResendInterval = 24 * time.Hour
	// ADR-0072
	countersResendInterval = 24 * time.Hour
	// ADR-0072
	dailyResendSlack = time.Hour
)

// ADR-0072
func counterKeepaliveDue(lastSent, now time.Time) bool {
	return lastSent.IsZero() || now.Sub(lastSent) >= countersResendInterval-dailyResendSlack
}

// ADR-0072
func shadowReadDue(lastRead, now time.Time, force bool) bool {
	return force || counterKeepaliveDue(lastRead, now)
}

func (d *device) ref() proto.DeviceRef {
	ipAddress := d.host
	if !d.snmpAvailable && d.ippTarget.IsIPPUSB() {
		ipAddress = ""
	}
	return proto.SanitizeDeviceRef(proto.DeviceRef{Serial: d.serial, Manufacturer: d.manufacturer, Model: d.model, Firmware: d.firmware, IPAddress: ipAddress})
}

type collectorPlan struct {
	definitionVersion string
	ruleID            string
	counterStrategy   string
	totalIsMono       bool
	mapTotalToMono    bool
	tonerStrategy     string
	errorStrategy     string
	serialOIDs        []string
	scalarCounter     *modeldefs.ScalarCounterDefinition
	indexedCounter    *modeldefs.IndexedCounterDefinition
	scalarToners      []modeldefs.ScalarTonerDefinition
	indexedToner      *modeldefs.IndexedTonerDefinition
	scalarErrors      []modeldefs.ScalarErrorDefinition
	indexedError      *modeldefs.IndexedErrorDefinition
	selectionRev      int
}

func (a *Agent) collectorPlanFor(d *device) collectorPlan {
	plan := collectorPlan{
		definitionVersion: builtinCapabilityDefinitionVersion,
		counterStrategy:   "builtin:auto",
		mapTotalToMono:    hasCompiledMonochromeTotalCertification(d),
		tonerStrategy:     "builtin:auto",
		errorStrategy:     "builtin:standard",
	}
	plan.selectionRev = snmp.CounterSelectionRevision(d.manufacturer, plan.counterStrategy)
	if a.modelDefinitions == nil {
		return plan
	}
	selection, matched, err := a.modelDefinitions.Resolve(modeldefs.Identity{
		Manufacturer: d.manufacturer,
		Model:        d.model,
		Firmware:     d.firmware,
		SysObjectID:  d.sysObjectID,
		SysDescr:     d.sysDescr,
	})
	if err != nil {
		a.log.Warn("ambiguous model definition ignored", slog.String("manufacturer", d.manufacturer),
			slog.String("model", d.model), slog.String("error", err.Error()))
		return plan
	}
	if !matched {
		return plan
	}
	return collectorPlan{
		definitionVersion: selection.DefinitionVersion,
		ruleID:            selection.DefinitionID,
		counterStrategy:   selection.CounterStrategy,
		selectionRev:      snmp.CounterSelectionRevision(d.manufacturer, selection.CounterStrategy),
		totalIsMono:       selection.TotalIsMono,
		mapTotalToMono:    plan.mapTotalToMono,
		tonerStrategy:     selection.TonerStrategy,
		errorStrategy:     selection.ErrorStrategy,
		serialOIDs:        selection.SerialOIDs,
		scalarCounter:     selection.ScalarCounter,
		indexedCounter:    selection.IndexedCounter,
		scalarToners:      selection.ScalarToners,
		indexedToner:      selection.IndexedToner,
		scalarErrors:      selection.ScalarErrors,
		indexedError:      selection.IndexedError,
	}
}

// ADR-0069
const knownPrinterRetention = 7 * 24 * time.Hour

// ADR-0069
const knownPrinterStateRefresh = 12 * time.Hour

// ADR-0075
func deviceKey(manufacturer, serial string) string {
	return strings.ToLower(strings.TrimSpace(manufacturer)) + "\x00" + serial
}

func canonicalBaselines(stored map[string]resetstate.Baseline) (map[string]resetstate.Baseline, error) {
	canonical := make(map[string]resetstate.Baseline, len(stored))
	exact := make(map[string]bool, len(stored))
	conflicting := map[string]bool{}
	for key, baseline := range stored {
		manufacturer, serial, scoped := strings.Cut(key, "\x00")
		if !scoped {
			canonical[key] = baseline
			continue
		}
		canonicalKey := deviceKey(manufacturer, serial)
		switch existing, seen := canonical[canonicalKey]; {
		case key == canonicalKey:
			canonical[canonicalKey], exact[canonicalKey] = baseline, true
			delete(conflicting, canonicalKey)
		case exact[canonicalKey]:
		case seen && existing != baseline:
			conflicting[canonicalKey] = true
		default:
			canonical[canonicalKey] = baseline
		}
	}
	if len(conflicting) == 0 {
		return canonical, nil
	}
	for key := range conflicting {
		delete(canonical, key)
	}
	return canonical, fmt.Errorf("%d reset baselines with conflicting manufacturer aliases ignored", len(conflicting))
}

func baselineForIdentity(baselines map[string]resetstate.Baseline, manufacturer, serial string) (resetstate.Baseline, bool) {
	if baseline, ok := baselines[deviceKey(manufacturer, serial)]; ok {
		return baseline, true
	}
	baseline, ok := baselines[serial]
	return baseline, ok
}

func (d *device) restoreLastTotal(baselines map[string]resetstate.Baseline, manufacturer string) {
	baseline, ok := baselineForIdentity(baselines, manufacturer, d.serial)
	if !ok {
		return
	}
	total := baseline.Total
	d.lastTotal, d.lastTotalUnit, d.lastTotalWrapBits = &total, baseline.Unit, baseline.WrapBits
}

func pollEach[T any](ctx context.Context, devs []*device, poll func(*device) (T, bool)) []T {
	sem := make(chan struct{}, pollConcurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var results []T
	for _, d := range devs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if result, ok := poll(d); ok {
				mu.Lock()
				results = append(results, result)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return results
}

func (a *Agent) snapshotDevices() []*device {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*device, 0, len(a.devices))
	for _, d := range a.devices {
		out = append(out, d)
	}
	return out
}

// ADR-0068
const maxOutboxBatches = 5000

// ADR-0068
const generalOutboxMaxBatches = maxOutboxBatches - 200

// ADR-0068
const maxOutboxBytes int64 = 512 << 20

// ADR-0068
const generalOutboxMaxBytes int64 = maxOutboxBytes - (32 << 20)

// ADR-0068
const maxQueuedPayloadBytes = 3 << 20
