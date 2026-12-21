package agent

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func counterSuppressionAgent(t *testing.T, serial string) (*Agent, *device, *tierFakeSession) {
	t.Helper()
	a := newTestAgent(t)
	fake := &tierFakeSession{serial: serial, printerStatus: 3, lifeCount: 5000, tonerLevel: 64}
	a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }
	d := &device{serial: serial, host: "192.168.1.50"}
	a.devices[deviceKey("", d.serial)] = d
	return a, d, fake
}

func TestScheduledCounterPollSuppressesUnchangedReading(t *testing.T) {
	a, d, fake := counterSuppressionAgent(t, "COUNTER-SUPPRESS")
	ctx := context.Background()

	if answered := a.pollCountersFor(ctx, []*device{d}, false); len(answered) != 1 {
		t.Fatalf("first reading was not uploaded: %v", answered)
	}
	d.counterCatchupPending = true
	if answered := a.pollCountersFor(ctx, []*device{d}, false); len(answered) != 0 {
		t.Fatalf("unchanged reading was uploaded again: %v", answered)
	}
	if d.counterCatchupPending {
		t.Fatal("suppressed but successful read was left pending for a catch-up")
	}
	if got := batchesOfKind(t, a, proto.KindCounters); len(got) != 1 {
		t.Fatalf("queued %d counter batches, want 1", len(got))
	}

	fake.lifeCount = 5007
	if answered := a.pollCountersFor(ctx, []*device{d}, false); len(answered) != 1 {
		t.Fatalf("changed reading was suppressed: %v", answered)
	}
	got := batchesOfKind(t, a, proto.KindCounters)
	if len(got) != 2 || got[1].Counters[0].Total == nil || *got[1].Counters[0].Total != 5007 {
		t.Fatalf("changed reading not queued: %+v", got)
	}
}

func TestUnchangedCounterIsResentAsDailyKeepalive(t *testing.T) {
	a, d, _ := counterSuppressionAgent(t, "COUNTER-KEEPALIVE")
	ctx := context.Background()
	a.pollCountersFor(ctx, []*device{d}, false)

	d.lastCounterSent = time.Now().Add(-(countersResendInterval - dailyResendSlack + time.Minute))
	if answered := a.pollCountersFor(ctx, []*device{d}, false); len(answered) != 1 {
		t.Fatalf("keepalive was not sent: %v", answered)
	}
	d.lastCounterSent = time.Now().Add(-2 * time.Hour)
	if answered := a.pollCountersFor(ctx, []*device{d}, false); len(answered) != 0 {
		t.Fatalf("unchanged hourly reading was uploaded: %v", answered)
	}
}

func TestForcedCounterPollIsNeverSuppressed(t *testing.T) {
	a, d, _ := counterSuppressionAgent(t, "COUNTER-FORCED")
	ctx := context.Background()
	a.pollCountersFor(ctx, []*device{d}, false)
	for i := range 3 {
		if answered := a.pollCountersFor(ctx, []*device{d}, true); len(answered) != 1 {
			t.Fatalf("forced poll %d was suppressed", i)
		}
	}
	if got := batchesOfKind(t, a, proto.KindCounters); len(got) != 4 {
		t.Fatalf("queued %d counter batches, want 4", len(got))
	}
}

func TestOnDemandCounterCommandIsForced(t *testing.T) {
	a, d, _ := counterSuppressionAgent(t, "COUNTER-COMMAND")
	a.pollCountersFor(context.Background(), []*device{d}, false)
	a.pollCountersNow(context.Background())
	if got := batchesOfKind(t, a, proto.KindCounters); len(got) != 2 {
		t.Fatalf("on-demand poll of an unchanged printer queued %d batches total, want 2", len(got))
	}
}

func TestBillingAnchorCaptureIsNeverSuppressed(t *testing.T) {
	a, printer := newAnchorTestAgent(t)
	fake := &tierFakeSession{serial: printer.serial, printerStatus: 3, lifeCount: 777, tonerLevel: 64}
	a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }
	if answered := a.pollCountersFor(context.Background(), []*device{printer}, false); len(answered) != 1 {
		t.Fatalf("baseline reading not uploaded: %v", answered)
	}

	a.checkAnchor(context.Background())

	got := batchesOfKind(t, a, proto.KindCounters)
	if len(got) != 2 {
		t.Fatalf("anchor capture of an unchanged printer queued %d counter batches total, want 2", len(got))
	}
	if printer.counterCatchupPending {
		t.Fatal("anchor capture left the counter read pending")
	}
}

func TestCounterFingerprintIgnoresCaptureTimeAndUptime(t *testing.T) {
	total, uptime, later := int64(10), int64(1), int64(99)
	base := proto.CounterReading{Device: proto.DeviceRef{Serial: "FP"}, CapturedAt: time.Now(), Total: &total,
		TotalUnit: proto.CounterUnitImpressions, UptimeSec: &uptime, CounterRule: "builtin:auto"}
	moved := base
	moved.CapturedAt = base.CapturedAt.Add(time.Hour)
	moved.UptimeSec = &later
	if fingerprintCounters(base) != fingerprintCounters(moved) {
		t.Fatal("capture time or uptime changed the fingerprint")
	}
	for name, mutate := range map[string]func(*proto.CounterReading){
		"total":    func(r *proto.CounterReading) { v := int64(11); r.Total = &v },
		"unit":     func(r *proto.CounterReading) { r.TotalUnit = "" },
		"mono":     func(r *proto.CounterReading) { v := int64(4); r.Mono = &v },
		"color":    func(r *proto.CounterReading) { v := int64(6); r.Color = &v },
		"scan":     func(r *proto.CounterReading) { v := int64(2); r.Scan = &v },
		"split":    func(r *proto.CounterReading) { r.HasSplit = true },
		"mono-tot": func(r *proto.CounterReading) { r.TotalIsMono = true },
		"rule":     func(r *proto.CounterReading) { r.CounterRule = "rule:x" },
	} {
		changed := base
		mutate(&changed)
		if fingerprintCounters(changed) == fingerprintCounters(base) {
			t.Errorf("%s change did not change the fingerprint", name)
		}
	}
}

func TestShadowCountersAreReadAtMostDaily(t *testing.T) {
	store, key := newShadowTestStore(t)
	if _, err := store.Install(signAgentTestBundle(t, shadowTestBundle(time.Now().UTC(), kyoceraShadowDefinition), key)); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t)
	a.shadowDefinitions = store
	a.dialFn = func(*device) (snmp.Session, error) { return &kyoceraSplitSession{serial: "KYOCERA-DAILY"}, nil }
	d := &device{
		serial: "KYOCERA-DAILY", host: "192.0.2.41", manufacturer: "Kyocera", model: "Color 5000",
		sysObjectID: "1.3.6.1.4.1.1347.99",
	}
	ctx := context.Background()

	for range 3 {
		a.pollCountersFor(ctx, []*device{d}, false)
	}
	if got := batchesOfKind(t, a, proto.KindShadowCounters); len(got) != 1 {
		t.Fatalf("hourly polls read shadow definitions %d times, want 1", len(got))
	}
	d.lastShadowAt = time.Now().Add(-24 * time.Hour)
	a.pollCountersFor(ctx, []*device{d}, false)
	if got := batchesOfKind(t, a, proto.KindShadowCounters); len(got) != 2 {
		t.Fatalf("daily shadow read missing: %d batches", len(got))
	}
	a.pollCountersFor(ctx, []*device{d}, true)
	if got := batchesOfKind(t, a, proto.KindShadowCounters); len(got) != 3 {
		t.Fatalf("forced poll skipped shadow read: %d batches", len(got))
	}
}

func TestShadowReadDueWindow(t *testing.T) {
	now := time.Now()
	cases := []struct {
		last  time.Time
		force bool
		want  bool
	}{
		{time.Time{}, false, true},
		{now.Add(-time.Hour), false, false},
		{now.Add(-23 * time.Hour), false, true},
		{now.Add(-time.Minute), true, true},
	}
	for i, tc := range cases {
		if got := shadowReadDue(tc.last, now, tc.force); got != tc.want {
			t.Errorf("case %d: shadowReadDue = %v, want %v", i, got, tc.want)
		}
	}
}

func TestSubDailyCounterScheduleRunsFromPreviousPoll(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{}
	a.cfg.Intervals.CountersMinutes = config.DefaultCounterIntervalMinutes
	a.cfg.Intervals.ReportTime = "10:00"
	a.applyRemoteConfig(client.RemoteConfig{Intervals: &client.RemoteIntervals{CountersMinutes: 60, SuppliesMinutes: 120}})
	last := at(t, "2026-07-06 13:17")

	if got := a.tierNextRun(tierCounters, true)(last); !got.Equal(last.Add(time.Hour)) {
		t.Fatalf("hourly counters next run = %s, want %s", got, last.Add(time.Hour))
	}
	if got := a.tierNextRun(tierSupplies, true)(last); !got.Equal(last.Add(2 * time.Hour)) {
		t.Fatalf("two-hourly toner next run = %s", got)
	}
	a.applyRemoteConfig(client.RemoteConfig{Intervals: &client.RemoteIntervals{CountersMinutes: 1440}})
	if got := a.tierNextRun(tierCounters, true)(last); !got.Equal(at(t, "2026-07-07 10:00")) {
		t.Fatalf("daily counters next run = %s", got)
	}
}

func TestRemoteHourlyIntervalIsAccepted(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{}
	a.applyRemoteConfig(client.RemoteConfig{Intervals: &client.RemoteIntervals{CountersMinutes: 60, SuppliesMinutes: 30}})
	if got := a.effectiveInterval(tierCounters); got != time.Hour {
		t.Fatalf("hourly counters clamped to %s", got)
	}
	if got := a.effectiveInterval(tierSupplies); got != time.Hour {
		t.Fatalf("30-minute toner must clamp to the 60-minute floor, got %s", got)
	}
}

func TestSpreadOffsetIsStableAndWithinInterval(t *testing.T) {
	interval := time.Hour
	slots := map[time.Duration]int{}
	for i := range 300 {
		key := deviceKey("Kyocera", fmt.Sprintf("SER-%04d", i))
		offset := spreadOffset(key, interval)
		if offset < 0 || offset >= interval {
			t.Fatalf("offset %s outside [0, %s)", offset, interval)
		}
		if offset%(interval/spreadSlots) != 0 {
			t.Fatalf("offset %s is not a slot boundary", offset)
		}
		if again := spreadOffset(key, interval); again != offset {
			t.Fatalf("offset not deterministic: %s then %s", offset, again)
		}
		slots[offset]++
	}
	if len(slots) != spreadSlots {
		t.Fatalf("300 devices used %d of %d slots", len(slots), spreadSlots)
	}
	for offset, n := range slots {
		if n > 300/spreadSlots*2 {
			t.Fatalf("slot %s holds %d devices; spread is lopsided", offset, n)
		}
	}
	if spreadOffset("x", 0) != 0 {
		t.Fatal("zero interval must not panic or offset")
	}
}

func TestSubDailyPollIsSpreadAndReadsEachDeviceOnce(t *testing.T) {
	a := newTestAgent(t)
	var devs []*device
	for i := range 40 {
		devs = append(devs, &device{serial: fmt.Sprintf("SPREAD-%02d", i)})
	}
	var waits []time.Duration
	a.spreadWaitFn = func(_ context.Context, delay time.Duration) bool {
		waits = append(waits, delay)
		return true
	}
	seen := map[string]int{}
	groups := 0
	a.pollSpread(context.Background(), devs, time.Hour, func(_ context.Context, group []*device) {
		groups++
		for _, d := range group {
			seen[d.serial]++
		}
	})
	if groups < 2 || len(waits) != groups {
		t.Fatalf("hourly poll ran in %d groups with %d waits; want a spread", groups, len(waits))
	}
	for i := 1; i < len(waits); i++ {
		if waits[i] <= waits[i-1] || waits[i] >= time.Hour {
			t.Fatalf("slot waits not increasing within the hour: %v", waits)
		}
	}
	if len(seen) != len(devs) {
		t.Fatalf("read %d of %d devices", len(seen), len(devs))
	}
	for serial, n := range seen {
		if n != 1 {
			t.Fatalf("%s read %d times in one interval", serial, n)
		}
	}

	waits, groups = nil, 0
	a.pollSpread(context.Background(), devs, 24*time.Hour, func(_ context.Context, group []*device) {
		groups++
		if len(group) != len(devs) {
			t.Fatalf("daily group has %d devices", len(group))
		}
	})
	if groups != 1 || len(waits) != 0 {
		t.Fatalf("daily poll spread: groups=%d waits=%d", groups, len(waits))
	}

	a.spreadWaitFn = func(context.Context, time.Duration) bool { return false }
	groups = 0
	a.pollSpread(context.Background(), devs, time.Hour, func(context.Context, []*device) { groups++ })
	if groups != 0 {
		t.Fatalf("cancelled spread still polled %d groups", groups)
	}
}

func TestHeartbeatAdvertisesHourlyCounterCapability(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{}
	health := a.heartbeatHealth()
	if health.CounterIntervalMinMinutes != 60 {
		t.Fatalf("counter_interval_min_minutes = %d, want 60", health.CounterIntervalMinMinutes)
	}
	batch := proto.TelemetryBatch{BatchID: "hb", Kind: proto.KindHeartbeat, Health: health}
	if err := batch.Validate(); err != nil {
		t.Fatalf("heartbeat with capability fails validation: %v", err)
	}
}
