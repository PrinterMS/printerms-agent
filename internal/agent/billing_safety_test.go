package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/knownprinters"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestStatusPollDuringSpreadForcesNoPollBeforeTheSlot(t *testing.T) {
	tiers := []struct {
		name    string
		poll    func(*Agent, context.Context)
		kind    string
		pending func(knownprinters.Hint) bool
	}{
		{"counters", (*Agent).pollCounters, proto.KindCounters, func(h knownprinters.Hint) bool { return h.CounterPending }},
		{"supplies", (*Agent).pollSupplies, proto.KindSupplies, func(h knownprinters.Hint) bool { return h.SupplyPending }},
	}
	for _, tier := range tiers {
		t.Run(tier.name, func(t *testing.T) {
			a := newTestAgent(t)
			a.cfg = knownPrinterTestConfig(t.TempDir())
			a.cfg.Intervals.CountersMinutes = 60
			a.cfg.Intervals.SuppliesMinutes = 60
			a.knownPrinters = knownprinters.NewStore(a.cfg.KnownDevicesPath())
			for i := range 24 {
				d := anchorTestDevice(fmt.Sprintf("SPREAD-%02d", i), fmt.Sprintf("192.168.1.%d", i+10))
				a.devices[deviceKey(d.manufacturer, d.serial)] = d
			}
			var inStatusPoll atomic.Bool
			a.dialFn = func(d *device) (snmp.Session, error) {
				if !inStatusPoll.Load() {
					hints, err := a.knownPrinters.Load()
					durable := slices.ContainsFunc(hints, func(h knownprinters.Hint) bool {
						return h.Serial == d.serial && tier.pending(h)
					})
					if err != nil || !durable {
						t.Errorf("%s was read before it was durably pending: %v", d.serial, err)
					}
				}
				return &tierFakeSession{serial: d.serial, printerStatus: 3, lifeCount: 5000, tonerLevel: 64}, nil
			}
			groups := 0
			a.spreadWaitFn = func(ctx context.Context, _ time.Duration) bool {
				groups++
				before := len(batchesOfKind(t, a, tier.kind))
				inStatusPoll.Store(true)
				a.pollStatus(ctx)
				inStatusPoll.Store(false)
				if after := len(batchesOfKind(t, a, tier.kind)); after != before {
					t.Fatalf("status poll before slot %d forced %d %s batches for printers whose slot had not come",
						groups, after-before, tier.name)
				}
				return true
			}

			tier.poll(a, context.Background())

			if groups < 2 {
				t.Fatalf("hourly cycle ran in %d groups; want a spread", groups)
			}
		})
	}
}

type gatedSession struct {
	snmp.Session
	entered, release chan struct{}
	once             sync.Once
}

func (s *gatedSession) Get(oids []string) ([]snmp.PDU, error) {
	s.once.Do(func() {
		close(s.entered)
		<-s.release
	})
	return s.Session.Get(oids)
}

// ADR-0064
func TestRunningPollKeepsNewerAnchorIntent(t *testing.T) {
	counters := func(d *device) bool { return d.counterCatchupPending }
	supplies := func(d *device) bool { return d.supplyCatchupPending }
	counterPersisted := func(h knownprinters.Hint) bool { return h.CounterPending }
	supplyPersisted := func(h knownprinters.Hint) bool { return h.SupplyPending }
	cases := []struct {
		name      string
		poll      func(*Agent, context.Context, []*device, bool) []string
		mark      func([]*device)
		pending   func(*device) bool
		persisted func(knownprinters.Hint) bool
		unchanged bool
	}{
		{"counter write-back", (*Agent).pollCountersFor, markCounterCatchupPending, counters, counterPersisted, false},
		{"counter suppression", (*Agent).pollCountersFor, markCounterCatchupPending, counters, counterPersisted, true},
		{"supply write-back", (*Agent).pollSuppliesFor, markSupplyCatchupPending, supplies, supplyPersisted, false},
		{"supply suppression", (*Agent).pollSuppliesFor, markSupplyCatchupPending, supplies, supplyPersisted, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			a, d := newAnchorTestAgent(t)
			devs := []*device{d}
			fake := &tierFakeSession{serial: d.serial, printerStatus: 3, lifeCount: 5000, tonerLevel: 64}
			a.dialFn = func(*device) (snmp.Session, error) { return fake, nil }
			if tc.unchanged && len(tc.poll(a, ctx, devs, false)) != 1 {
				t.Fatal("baseline poll was not uploaded")
			}

			gate := &gatedSession{Session: fake, entered: make(chan struct{}), release: make(chan struct{})}
			var dials atomic.Int32
			a.dialFn = func(*device) (snmp.Session, error) {
				if dials.Add(1) == 1 {
					return gate, nil
				}
				return nil, errors.New("printer went offline")
			}
			release := sync.OnceFunc(func() { close(gate.release) })
			defer release()

			tc.mark(devs)
			a.persistKnownDevices()
			scheduled := make(chan []string, 1)
			go func() { scheduled <- tc.poll(a, ctx, devs, false) }()
			<-gate.entered

			lastSaved := func() time.Time {
				a.knownStateMu.Lock()
				defer a.knownStateMu.Unlock()
				return a.knownStateLastSaved
			}
			before := lastSaved()
			anchored := make(chan struct{})
			go func() {
				defer close(anchored)
				a.checkAnchor(ctx)
			}()
			for deadline := time.Now().Add(5 * time.Second); lastSaved().Equal(before); time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the anchor did not persist its intent")
				}
			}
			release()
			answered := <-scheduled
			<-anchored

			if suppressed := len(answered) == 0; suppressed != tc.unchanged {
				t.Fatalf("scheduled poll suppressed = %t, want %t", suppressed, tc.unchanged)
			}
			if month, err := a.cfg.LoadAnchorMonth(); err != nil || month == "" {
				t.Fatalf("anchor month = %q, %v; want it saved", month, err)
			}
			var pending bool
			d.view(func(d *device) { pending = tc.pending(d) })
			if !pending {
				t.Fatal("the older poll erased the anchor's catch-up intent")
			}
			a.persistKnownDevices()
			if hints, err := a.knownPrinters.Load(); err != nil || len(hints) != 1 || !tc.persisted(hints[0]) {
				t.Fatalf("anchor intent is not persisted: %+v, %v", hints, err)
			}
		})
	}
}

func TestCounterQueryIgnoresIPPBackoff(t *testing.T) {
	for _, force := range []bool{false, true} {
		t.Run(fmt.Sprintf("force=%t", force), func(t *testing.T) {
			a := newTestAgent(t)
			d := &device{serial: "IPP-COUNTER", host: "192.0.2.30", ippRetryAfter: time.Now().Add(time.Hour)}
			a.dialFn = func(*device) (snmp.Session, error) {
				return &ricohCounterSession{serial: d.serial, total: 500}, nil
			}
			impressions := int64(900)
			a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
				return printeripp.Snapshot{Serial: d.serial, Counter: &impressions}, nil
			}
			reading := singleCounterReading(t, a, a.pollCountersFor(context.Background(), []*device{d}, force))
			if reading.Total == nil || *reading.Total != impressions || reading.TotalUnit != proto.CounterUnitImpressions {
				t.Fatalf("backoff switched the billed total to %d %s, want %d impressions", *reading.Total, reading.TotalUnit, impressions)
			}
		})
	}
}

func TestSupplyQueryIgnoresIPPBackoff(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "IPP-SUPPLY", host: "192.0.2.31", ippRetryAfter: time.Now().Add(time.Hour)}
	a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("SNMP unavailable") }
	calls := 0
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		calls++
		return printeripp.Snapshot{Serial: d.serial}, nil
	}
	a.pollSuppliesFor(context.Background(), []*device{d}, true)
	if calls != 1 {
		t.Fatalf("supply query ran %d times during the status backoff, want 1", calls)
	}
}

func TestIdentityQueryIgnoresIPPBackoff(t *testing.T) {
	a := newTestAgent(t)
	d := &device{
		serial: "IPP-IDENTITY", host: "192.0.2.32", identitySource: discovery.IdentitySourceIPP,
		ippRetryAfter: time.Now().Add(time.Hour),
	}
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: d.serial}, nil
	}
	if proven, err := a.initialIPPIdentity(context.Background(), d); !proven || err != nil {
		t.Fatalf("identity query was held back: %t, %v", proven, err)
	}
}

func TestIPPBackoffStartsOnlyOnConnectionRefused(t *testing.T) {
	dialError := func(err error) error {
		return fmt.Errorf("IPP query failed: %w", &net.OpError{Op: "dial", Net: "tcp", Err: err})
	}
	cases := []struct {
		name    string
		err     error
		backoff bool
	}{
		{"refused", dialError(os.NewSyscallError("connect", syscall.ECONNREFUSED)), true},
		{"refused on Windows", dialError(os.NewSyscallError("connectex", syscall.Errno(10061))), true},
		{"refused on Windows without a dial error", fmt.Errorf("post: %w", syscall.Errno(10061)), true},
		{"dial timeout", dialError(os.ErrDeadlineExceeded), false},
		{"deadline exceeded", fmt.Errorf("IPP query failed: %w", context.DeadlineExceeded), false},
		{"request timeout", fmt.Errorf("IPP query failed: %w", os.ErrDeadlineExceeded), false},
		{"host unreachable", dialError(os.NewSyscallError("connect", syscall.EHOSTUNREACH)), false},
		{"network unreachable", dialError(os.NewSyscallError("connect", syscall.ENETUNREACH)), false},
		{"other dial error", dialError(errors.New("no route")), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestAgent(t)
			d := &device{serial: "IPP-STATUS", host: "192.0.2.33"}
			a.dialFn = func(*device) (snmp.Session, error) {
				return &tierFakeSession{serial: d.serial, printerStatus: 3}, nil
			}
			calls := 0
			a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
				calls++
				return printeripp.Snapshot{}, tc.err
			}
			a.pollStatusFor(context.Background(), []*device{d}, true)
			a.pollStatusFor(context.Background(), []*device{d}, true)
			if started := !d.ippRetryAfter.IsZero(); started != tc.backoff || (calls == 1) != tc.backoff {
				t.Fatalf("backoff started = %t after %d status queries, want %t", started, calls, tc.backoff)
			}
		})
	}
}

func TestRefusedCounterQueryDoesNotStartIPPBackoff(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "IPP-REFUSED", host: "192.0.2.34"}
	a.dialFn = func(*device) (snmp.Session, error) { return &ricohCounterSession{serial: d.serial, total: 500}, nil }
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{}, refusedIPP()
	}
	a.pollCountersFor(context.Background(), []*device{d}, true)
	if !d.ippRetryAfter.IsZero() {
		t.Fatal("a counter query started the status tier's backoff")
	}
}

func TestDiscoveryRouteChangeClearsIPPBackoff(t *testing.T) {
	route := printeripp.Target{Host: "192.0.2.35", ResourcePath: "/ipp/print"}
	cases := []struct {
		name    string
		host    string
		target  printeripp.Target
		cleared bool
	}{
		{"same route", route.Host, route, false},
		{"new host", "192.0.2.36", route, true},
		{"new target", route.Host, printeripp.Target{Host: route.Host, ResourcePath: "/ipp/printer"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &device{serial: "MOVED", host: route.Host, ippTarget: route, ippRetryAfter: time.Now().Add(time.Hour)}
			refreshDiscoveredDevice(d, discovery.Identity{Serial: d.serial, Host: tc.host, IPPTarget: tc.target}, time.Now())
			if cleared := d.ippRetryAfter.IsZero(); cleared != tc.cleared {
				t.Fatalf("backoff cleared = %t, want %t", cleared, tc.cleared)
			}
		})
	}
}

func TestRefusalFromOldRouteDoesNotBackOffTheNewOne(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "MOVED-MID-POLL", host: "192.0.2.37"}
	a.dialFn = func(*device) (snmp.Session, error) { return &tierFakeSession{serial: d.serial, printerStatus: 3}, nil }
	a.ippQueryFn = func(context.Context, string, string) (printeripp.Snapshot, error) {
		refreshDiscoveredDevice(d, discovery.Identity{Serial: "MOVED-MID-POLL", Host: "192.0.2.38"}, time.Now())
		return printeripp.Snapshot{}, refusedIPP()
	}
	a.pollStatusFor(context.Background(), []*device{d}, true)
	if !d.ippRetryAfter.IsZero() {
		t.Fatal("the old route's refusal backed off the new route")
	}
}

func TestFailedMonochromeProofIsRetriedOnTheNextPoll(t *testing.T) {
	a := newTestAgent(t)
	d := &device{
		serial: "MONO-RETRY", host: "192.0.2.40", manufacturer: "Ricoh", model: "RICOH MP 3555",
		sysObjectID: "1.3.6.1.4.1.367.1.1",
	}
	session := &ricohCounterSession{serial: d.serial, model: d.model, total: 100, mono: 90}
	a.dialFn = func(*device) (snmp.Session, error) { return session, nil }
	a.pollCountersFor(context.Background(), []*device{d}, true)

	session.monoMarker = true
	a.pollCountersFor(context.Background(), []*device{d}, true)

	counters := batchesOfKind(t, a, proto.KindCounters)
	if len(counters) != 2 || counters[1].Counters[0].Mono == nil || *counters[1].Counters[0].Mono != 90 || !counters[1].Counters[0].HasSplit {
		t.Fatalf("second poll carries no mono split: %+v", counters)
	}
	var state string
	for _, batch := range batchesOfKind(t, a, proto.KindCapabilities) {
		for _, capability := range batch.Capabilities {
			if capability.Metric == proto.CapabilityMetricCounter {
				state = capability.State
			}
		}
	}
	if state != proto.CapabilityStateAvailable {
		t.Fatalf("mono split is %q after a good proof, want %q", state, proto.CapabilityStateAvailable)
	}
}

func TestPlainIPPPrinterAlsoAdvertisedAsIPPSIsDiscovered(t *testing.T) {
	const host = "10.0.0.5"
	a := discoveryProgressAgent(t, t.TempDir())
	a.cfg.CIDRs = []string{host}
	plain := printeripp.Target{Host: host, ResourcePath: "/ipp/print"}
	secure := printeripp.Target{Host: host, ResourcePath: "/ipp/print", Secure: true}
	a.ippTargetBrowser = &fixedIPPTargetBrowser{targets: []printeripp.Target{plain, secure}}
	var dials atomic.Int32
	a.prober = discovery.NewProber(func(snmp.Config) (snmp.Session, error) {
		dials.Add(1)
		return nil, errors.New("no SNMP")
	}, []string{"public"}, nil, time.Millisecond, 0)
	a.prober.SetIPPTargetDiscovery(func(_ context.Context, target printeripp.Target) (printeripp.Snapshot, error) {
		if target.Secure {
			return printeripp.Snapshot{}, errors.New("x509: certificate signed by unknown authority")
		}
		return printeripp.Snapshot{Serial: "IPP-ONLY", Model: "Example IPP"}, nil
	})
	a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("no SNMP") }

	a.attemptDiscovery(context.Background())
	a.primeWG.Wait()

	var found *device
	for _, d := range a.snapshotDevices() {
		if d.serial == "IPP-ONLY" {
			found = d
		}
	}
	if found == nil {
		t.Fatal("the plain-IPP printer vanished because it also advertises IPPS")
	}
	if found.ippTarget != plain {
		t.Fatalf("retained route = %+v, want %+v", found.ippTarget, plain)
	}
	if got := dials.Load(); got != 6 {
		t.Fatalf("sweep made %d SNMP dials, want 6 (the host and both targets)", got)
	}
}

type walkCountingRicohSession struct {
	*ricohCounterSession
	tableWalks int
}

func (s *walkCountingRicohSession) Get(oids []string) ([]snmp.PDU, error) {
	out, err := s.ricohCounterSession.Get(oids)
	if err != nil {
		return nil, err
	}
	for _, column := range []string{testRicohCounterTypeCol, testRicohCounterValueCol} {
		cells, err := s.ricohCounterSession.Walk(column)
		if err != nil {
			return nil, err
		}
		for _, cell := range cells {
			if slices.ContainsFunc(oids, func(oid string) bool { return strings.TrimPrefix(oid, ".") == cell.OID }) {
				out = append(out, cell)
			}
		}
	}
	return out, nil
}

func (s *walkCountingRicohSession) Walk(oid string) ([]snmp.PDU, error) {
	if oid == testRicohCounterTypeCol {
		s.tableWalks++
	}
	return s.ricohCounterSession.Walk(oid)
}

func TestEveryScheduledCounterPollWalksTheTable(t *testing.T) {
	ctx := context.Background()
	a := newTestAgent(t)
	d := &device{serial: "WALK-1", host: "192.0.2.41", manufacturer: "Ricoh", model: "RICOH IM C3000"}
	session := &walkCountingRicohSession{ricohCounterSession: &ricohCounterSession{serial: d.serial, model: d.model, total: 100, mono: 90}}
	a.dialFn = func(*device) (snmp.Session, error) { return session, nil }

	a.pollCountersFor(ctx, []*device{d}, false)
	if session.tableWalks != 1 {
		t.Fatalf("first scheduled poll walked the counter table %d times, want 1", session.tableWalks)
	}
	color := int64(10)
	session.color = &color
	a.pollCountersFor(ctx, []*device{d}, false)
	if session.tableWalks != 2 {
		t.Fatalf("two scheduled polls walked the counter table %d times, want 2", session.tableWalks)
	}

	batches := batchesOfKind(t, a, proto.KindCounters)
	if len(batches) != 2 || batches[1].Counters[0].Color == nil || *batches[1].Counters[0].Color != color {
		t.Fatalf("second poll missed the color row: %+v", batches)
	}
}
