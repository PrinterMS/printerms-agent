package agent

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

// ADR-0064
func (a *Agent) tickLoopFrom(ctx context.Context, next func(time.Time) time.Time, fn func(context.Context), fromStart bool) {
	lastRun := time.Now()
	reconfig := a.reconfigWait()
	armDelay := func() time.Duration {
		if d := time.Until(next(lastRun)); d > 0 {
			return d
		}
		return 0
	}
	timer := time.NewTimer(armDelay())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if time.Now().Before(next(lastRun)) {
				timer.Reset(armDelay())
				continue
			}
			started := time.Now()
			fn(ctx)
			lastRun = time.Now()
			if fromStart {
				lastRun = started
			}
			timer.Reset(armDelay())
		case <-reconfig:
			reconfig = a.reconfigWait()
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(armDelay())
		}
	}
}

// ADR-0064
func (a *Agent) tierNextRun(tier string, schedulable bool) func(time.Time) time.Time {
	return func(lastRun time.Time) time.Time {
		d := a.effectiveInterval(tier)
		if schedulable && d >= 24*time.Hour {
			hh, mm := a.effectiveReportTime()
			return nextScheduledRun(lastRun.In(a.effectiveReportLocation()), d, hh, mm)
		}
		return lastRun.Add(d)
	}
}

const defaultReportHour, defaultReportMinute = 10, 0

// ADR-0064
func nextScheduledRun(lastRun time.Time, interval time.Duration, hh, mm int) time.Time {
	days := int((interval + 12*time.Hour) / (24 * time.Hour))
	if days < 1 {
		days = 1
	}
	if days == 1 {
		candidate := reportTimeOn(lastRun, hh, mm)
		if candidate.After(lastRun) {
			return candidate
		}
		return reportTimeOn(lastRun.AddDate(0, 0, 1), hh, mm)
	}
	return reportTimeOn(lastRun.AddDate(0, 0, days), hh, mm)
}

func reportTimeOn(date time.Time, hour, minute int) time.Time {
	return time.Date(date.Year(), date.Month(), date.Day(), hour, minute, 0, 0, date.Location())
}

// ADR-0064
func (a *Agent) effectiveReportTime() (hh, mm int) {
	a.mu.Lock()
	rt := a.remoteIntervals.ReportTime
	a.mu.Unlock()
	if rt == "" && a.cfg != nil {
		rt = a.cfg.Intervals.ReportTime
	}
	if hh, mm, ok := parseReportTime(rt); ok {
		return hh, mm
	}
	return defaultReportHour, defaultReportMinute
}

// ADR-0064
func (a *Agent) effectiveReportLocation() *time.Location {
	a.mu.Lock()
	zone := a.remoteIntervals.Timezone
	a.mu.Unlock()
	if zone == "" && a.cfg != nil {
		zone = a.cfg.Intervals.Timezone
	}
	if zone == "" {
		return time.Local
	}
	a.reportLocationsMu.Lock()
	defer a.reportLocationsMu.Unlock()
	cached, warned := a.reportLocations[zone]
	if cached != nil {
		return cached
	}
	if a.reportLocations == nil {
		a.reportLocations = map[string]*time.Location{}
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		if !warned {
			a.reportLocations[zone] = nil
			a.log.Warn("invalid remote report timezone; using host local time", slog.String("timezone", zone))
		}
		return time.Local
	}
	a.reportLocations[zone] = location
	return location
}

func parseReportTime(s string) (hh, mm int, ok bool) {
	h, m, found := strings.Cut(strings.TrimSpace(s), ":")
	if !found || len(m) != 2 {
		return 0, 0, false
	}
	hv, err1 := strconv.Atoi(h)
	mv, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hv < 0 || hv > 23 || mv < 0 || mv > 59 {
		return 0, 0, false
	}
	return hv, mv, true
}

func (a *Agent) reconfigWait() <-chan struct{} {
	a.reconfigMu.Lock()
	defer a.reconfigMu.Unlock()
	return a.reconfigCh
}

func (a *Agent) reconfigBroadcast() {
	a.reconfigMu.Lock()
	defer a.reconfigMu.Unlock()
	close(a.reconfigCh)
	a.reconfigCh = make(chan struct{})
}

// ADR-0064
func (a *Agent) currentRole() string {
	if work := a.workGate.Snapshot(time.Now()); work.Required {
		if work.Live {
			return roleActive
		}
		return roleStandby
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.role == "" {
		return roleActive
	}
	return a.role
}

func (a *Agent) effectiveInterval(tier string) time.Duration {
	if remote := a.remoteIntervalMinutes(tier); remote > 0 {
		return minutes(remote)
	}
	return minutes(a.localIntervalMinutes(tier))
}

func (a *Agent) remoteIntervalMinutes(tier string) int {
	a.mu.Lock()
	ri := a.remoteIntervals
	a.mu.Unlock()
	switch tier {
	case tierCounters:
		return ri.CountersMinutes
	case tierSupplies:
		return ri.SuppliesMinutes
	case tierStatus:
		return ri.StatusMinutes
	case tierHeartbeat:
		if a.workGate.Snapshot(time.Now()).Required {
			return 1
		}
		return ri.HeartbeatMinutes
	case tierDiscovery:
		return ri.DiscoveryMinutes
	default:
		return 0
	}
}

func (a *Agent) localIntervalMinutes(tier string) int {
	local := config.Intervals{}
	if a.cfg != nil {
		local = a.cfg.Intervals
	}
	value, fallback := local.CountersMinutes, config.DefaultCounterIntervalMinutes
	switch tier {
	case tierSupplies:
		value, fallback = local.SuppliesMinutes, config.DefaultSupplyIntervalMinutes
	case tierStatus:
		value, fallback = local.StatusMinutes, config.DefaultStatusIntervalMinutes
	case tierHeartbeat:
		value, fallback = local.HeartbeatMinutes, config.DefaultHeartbeatIntervalMinutes
	case tierDiscovery:
		value, fallback = local.DiscoveryMinutes, config.DefaultDiscoveryIntervalMinutes
	}
	if a.cfg != nil {
		return value
	}
	return fallback
}

// ADR-0064
func (a *Agent) checkAnchor(ctx context.Context) {
	if a.currentRole() == roleStandby {
		return
	}
	collectCounters := a.collectionEnabled(tierCounters)
	collectSupplies := a.collectionEnabled(tierSupplies)
	if !collectCounters && !collectSupplies {
		return
	}
	a.mu.Lock()
	day := a.anchorDay
	a.mu.Unlock()
	lastMonth, loadErr := a.cfg.LoadAnchorMonth()
	if loadErr != nil {
		a.log.Warn("billing-window anchor marker rejected; retrying fail-safe", slog.String("error", loadErr.Error()))
	}
	fire, monthKey := shouldFireAnchor(time.Now().In(a.effectiveReportLocation()), day, lastMonth)
	if !fire {
		return
	}
	a.log.Info("billing-window anchor reached; forcing enabled scheduled captures",
		slog.Int("anchorDay", day), slog.String("month", monthKey))
	devs := a.snapshotDevices()
	if len(devs) == 0 {
		a.log.Warn("billing-window anchor: no known devices; will retry within the month",
			slog.String("month", monthKey))
		return
	}
	markAnchorCatchupPending(devs, collectCounters, collectSupplies)
	retryIntentDurable := a.persistKnownDevices()
	if collectCounters {
		a.pollCountersFor(ctx, devs, true)
	}
	if collectSupplies {
		a.pollSuppliesFor(ctx, devs, true)
	}
	if !retryIntentDurable {
		a.log.Warn("billing-window anchor: retry intent was not fully durable; will retry within the month",
			slog.String("month", monthKey))
		return
	}
	if err := a.cfg.SaveAnchorMonth(monthKey); err != nil {
		a.log.Warn("persist anchor marker failed; capture may re-fire this month", slog.String("error", err.Error()))
	}
}

func markAnchorCatchupPending(devices []*device, countersEnabled, suppliesEnabled bool) {
	for _, device := range devices {
		device.stateMu.Lock()
		if countersEnabled {
			device.markCounterCatchupLocked()
		} else {
			device.counterCatchupPending = false
		}
		if suppliesEnabled {
			device.markSupplyCatchupLocked()
		} else {
			device.supplyCatchupPending = false
		}
		device.stateMu.Unlock()
	}
}

// ADR-0064
func shouldFireAnchor(now time.Time, anchorDay int, lastFiredMonth string) (bool, string) {
	if anchorDay <= 0 {
		anchorDay = defaultAnchorDay
	}
	if dim := daysInMonth(now.Year(), now.Month()); anchorDay > dim {
		anchorDay = dim
	}
	monthKey := now.Format("2006-01")
	if lastFiredMonth == monthKey {
		return false, monthKey
	}
	return now.Day() >= anchorDay, monthKey
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.Local).Day()
}
