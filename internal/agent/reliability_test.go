package agent

import (
	"context"
	"math"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type serialFakeSession struct {
	serial string
	total  int64
	unit   int64
}

func (f *serialFakeSession) Get(oids []string) ([]snmp.PDU, error) {
	var out []snmp.PDU
	for _, o := range oids {
		switch o {
		case snmp.OIDPrtGeneralSerialNumber:
			if f.serial != "" {
				out = append(out, snmp.StrPDU(o, f.serial))
			}
		case snmp.OIDPrtMarkerLifeCount:
			out = append(out, snmp.IntPDU(o, f.total))
		case snmp.OIDPrtMarkerCounterUnit:
			unit := f.unit
			if unit == 0 {
				unit = 7
			}
			out = append(out, snmp.IntPDU(o, unit))
		}
	}
	return out, nil
}
func (f *serialFakeSession) Walk(string) ([]snmp.PDU, error) { return nil, nil }
func (f *serialFakeSession) Close() error                    { return nil }

type customSerialSession struct {
	oid   string
	value string
}

func (session *customSerialSession) Get(oids []string) ([]snmp.PDU, error) {
	for _, oid := range oids {
		if oid == session.oid {
			return []snmp.PDU{snmp.StrPDU(oid, session.value)}, nil
		}
	}
	return nil, nil
}

func (session *customSerialSession) Walk(string) ([]snmp.PDU, error) { return nil, nil }
func (session *customSerialSession) Close() error                    { return nil }

type ambiguousSerialSession struct{}

func (*ambiguousSerialSession) Get(oids []string) ([]snmp.PDU, error) {
	for _, oid := range oids {
		if oid == snmp.OIDPrtGeneralSerialNumber {
			return []snmp.PDU{
				snmp.StrPDU(oid, "EXPECTED-1"),
				snmp.StrPDU(oid, "OTHER-PRINTER"),
			}, nil
		}
	}
	return nil, nil
}

func (*ambiguousSerialSession) Walk(string) ([]snmp.PDU, error) { return nil, nil }
func (*ambiguousSerialSession) Close() error                    { return nil }

func TestChunkBatchesRespectsCap(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(d *device) (snmp.Session, error) {
		return &serialFakeSession{serial: d.serial, total: 10}, nil
	}
	devs := make([]*device, 0, proto.MaxBatchDevices+50)
	for i := 0; i < proto.MaxBatchDevices+50; i++ {
		d := &device{serial: string(rune('A'+i%26)) + strconv.Itoa(i), host: "10.0.0.1"}
		devs = append(devs, d)
	}
	a.pollCountersFor(context.Background(), devs, true)

	batches := queuedBatches(t, a)
	if len(batches) < 2 {
		t.Fatalf("expected the oversized cycle to split into >=2 batches, got %d", len(batches))
	}
	total := 0
	for _, b := range batches {
		if len(b.Counters) > proto.MaxBatchDevices {
			t.Fatalf("batch carries %d records, over the %d cap", len(b.Counters), proto.MaxBatchDevices)
		}
		if err := b.Validate(); err != nil {
			t.Fatalf("chunked batch failed validation: %v", err)
		}
		total += len(b.Counters)
	}
	if total != proto.MaxBatchDevices+50 {
		t.Fatalf("chunks carry %d records total, want %d", total, proto.MaxBatchDevices+50)
	}
}

func TestVerifyIdentityRejectsMismatch(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) {
		return &serialFakeSession{serial: "OTHER-PRINTER", total: 999}, nil
	}
	d := &device{serial: "EXPECTED-1", host: "10.0.0.5"}

	answered := a.pollCountersFor(context.Background(), []*device{d}, true)
	if len(answered) != 0 {
		t.Fatalf("a serial mismatch must yield no reading, got %v", answered)
	}
	if got := queuedBatches(t, a); len(got) != 0 {
		t.Fatalf("no batch should be enqueued on serial mismatch, got %d", len(got))
	}
}

func TestVerifyIdentityRejectsMissingSerial(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) {
		return &serialFakeSession{total: 999}, nil
	}
	d := &device{serial: "EXPECTED-1", host: "10.0.0.5"}

	answered := a.pollCountersFor(context.Background(), []*device{d}, true)
	if len(answered) != 0 {
		t.Fatalf("an unproven identity must yield no reading, got %v", answered)
	}
	if got := queuedBatches(t, a); len(got) != 0 {
		t.Fatalf("no batch should be enqueued without a serial proof, got %d", len(got))
	}
}

func TestVerifyIdentityRejectsDuplicateSerialBindings(t *testing.T) {
	a := newTestAgent(t)
	d := &device{serial: "EXPECTED-1", host: "10.0.0.5"}

	if a.verifyIdentity(&ambiguousSerialSession{}, d, collectorPlan{}) {
		t.Fatal("poll-time identity gate accepted conflicting serial bindings")
	}
}

func TestVerifyIdentityAcceptsMatch(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(d *device) (snmp.Session, error) {
		return &serialFakeSession{serial: d.serial, total: 4242}, nil
	}
	d := &device{serial: "EXPECTED-1", host: "10.0.0.5"}

	answered := a.pollCountersFor(context.Background(), []*device{d}, true)
	if len(answered) != 1 || answered[0] != deviceKey(d.manufacturer, d.serial) {
		t.Fatalf("a matching serial must yield a reading, got %v", answered)
	}
}

func TestVerifyIdentityUsesOnlyTheVerifiedCustomSerialFallback(t *testing.T) {
	const serialOID = "1.3.6.1.4.1.55555.1.0"
	a := newTestAgent(t)
	session := &customSerialSession{oid: serialOID, value: "EXPECTED-CUSTOM-1"}
	d := &device{serial: "EXPECTED-CUSTOM-1", host: "10.0.0.6"}
	plan := collectorPlan{serialOIDs: []string{serialOID}}

	matched := a.verifyIdentity(session, d, plan)
	d.serial = "OTHER-CUSTOM-2"
	mismatched := a.verifyIdentity(session, d, plan)

	if !matched || mismatched {
		t.Fatalf("custom serial identity matched=%t mismatched=%t", matched, mismatched)
	}
}

func TestCounterSplitForReadingRejectsValuesThatDoNotReconcileWithTotal(t *testing.T) {
	value := func(number int64) *int64 { return &number }
	tests := []struct {
		name             string
		total            *int64
		vendor           snmp.VendorCounters
		wantMono         *int64
		wantColor        *int64
		wantReported     bool
		wantInconsistent bool
	}{
		{
			name: "complete split equals total", total: value(100),
			vendor:   snmp.VendorCounters{Mono: value(70), Color: value(30)},
			wantMono: value(70), wantColor: value(30), wantReported: true,
		},
		{
			name: "missing color is proven zero by equality", total: value(100),
			vendor: snmp.VendorCounters{Mono: value(100)}, wantMono: value(100), wantReported: true,
		},
		{
			name: "partial split is omitted", total: value(100),
			vendor: snmp.VendorCounters{Mono: value(70)}, wantReported: true, wantInconsistent: true,
		},
		{
			name: "split overflow is omitted", total: value(100),
			vendor:       snmp.VendorCounters{Mono: value(math.MaxInt64), Color: value(1)},
			wantReported: true, wantInconsistent: true,
		},
		{
			name: "declared unsplit pages accept a small shortfall", total: value(33810),
			vendor:   snmp.VendorCounters{Mono: value(26548), Color: value(7255), TotalIncludesUnsplitPages: true},
			wantMono: value(26548), wantColor: value(7255), wantReported: true,
		},
		{
			name: "declared unsplit pages accept the minimum page allowance", total: value(10000),
			vendor:   snmp.VendorCounters{Mono: value(7000), Color: value(2800), TotalIncludesUnsplitPages: true},
			wantMono: value(7000), wantColor: value(2800), wantReported: true,
		},
		{
			name: "declared unsplit pages scale the allowance with the total", total: value(1000000),
			vendor:   snmp.VendorCounters{Mono: value(800000), Color: value(195000), TotalIncludesUnsplitPages: true},
			wantMono: value(800000), wantColor: value(195000), wantReported: true,
		},
		{
			name: "declared unsplit pages reject a shortfall beyond the allowance", total: value(1000000),
			vendor:       snmp.VendorCounters{Mono: value(800000), Color: value(194999), TotalIncludesUnsplitPages: true},
			wantReported: true, wantInconsistent: true,
		},
		{
			name: "declared unsplit pages never accept a split above the total", total: value(33810),
			vendor:       snmp.VendorCounters{Mono: value(26548), Color: value(7263), TotalIncludesUnsplitPages: true},
			wantReported: true, wantInconsistent: true,
		},
		{
			name: "declared unsplit pages need both components", total: value(33810),
			vendor:       snmp.VendorCounters{Mono: value(33800), TotalIncludesUnsplitPages: true},
			wantReported: true, wantInconsistent: true,
		},
		{
			name: "undeclared packs keep exact equality", total: value(33810),
			vendor:       snmp.VendorCounters{Mono: value(26548), Color: value(7255)},
			wantReported: true, wantInconsistent: true,
		},
		{
			name:     "split-only reading remains available for certified collectors",
			vendor:   snmp.VendorCounters{Mono: value(70), Color: value(30)},
			wantMono: value(70), wantColor: value(30), wantReported: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := counterSplitForReading(test.total, proto.CounterUnitImpressions, test.vendor)
			if got.reported != test.wantReported || got.inconsistent != test.wantInconsistent ||
				!equalCounterPointer(got.mono, test.wantMono) || !equalCounterPointer(got.color, test.wantColor) {
				t.Fatalf("counterSplitForReading() = %+v, want mono=%v color=%v reported=%t inconsistent=%t",
					got, test.wantMono, test.wantColor, test.wantReported, test.wantInconsistent)
			}
		})
	}

	t.Run("sheet total is not compared with impression split", func(t *testing.T) {
		got := counterSplitForReading(value(50), proto.CounterUnitSheets, snmp.VendorCounters{
			Mono: value(70), Color: value(30),
		})
		if got.inconsistent || !equalCounterPointer(got.mono, value(70)) || !equalCounterPointer(got.color, value(30)) {
			t.Fatalf("sheet total invalidated independent impression split: %+v", got)
		}
	})
}

func TestCounterPollPreservesSheetUnitWithoutFalseReset(t *testing.T) {
	a := newTestAgent(t)
	printer := &device{
		serial: "SHEET-1", host: "192.0.2.40", lastTotal: i64(1000),
		lastTotalUnit: proto.CounterUnitImpressions,
	}
	a.dialFn = func(*device) (snmp.Session, error) {
		return &serialFakeSession{serial: printer.serial, total: 500, unit: 8}, nil
	}

	answered := a.pollCountersFor(context.Background(), []*device{printer}, true)
	batches := batchesOfKind(t, a, proto.KindCounters)

	if len(answered) != 1 || len(batches) != 1 || len(batches[0].Counters) != 1 {
		t.Fatalf("sheet counter poll = answered:%v batches:%+v", answered, batches)
	}
	reading := batches[0].Counters[0]
	if reading.Total == nil || *reading.Total != 500 || reading.TotalUnit != proto.CounterUnitSheets || reading.ResetDetected {
		t.Fatalf("sheet counter reading = %+v", reading)
	}
	if printer.lastTotalUnit != proto.CounterUnitSheets {
		t.Fatalf("committed total unit = %q, want sheets", printer.lastTotalUnit)
	}
}

func equalCounterPointer(left, right *int64) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

func TestDiscoveryHostsScanless(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{
		CIDRs:     []string{"10.0.0.7", "192.168.1.0/24"},
		Discovery: config.DiscoveryConfig{Scanless: true, MaxHosts: 8192},
	}
	hosts := a.planDiscoveryWindow(a.effectiveCIDRs()).hosts
	if len(hosts) != 1 || hosts[0] != "10.0.0.7" {
		t.Fatalf("scanless mode must probe only bare IPs, got %v", hosts)
	}
}

func TestAmbiguousDiscoverySerialsFailClosed(t *testing.T) {
	found := []discovery.Identity{
		{Host: "10.0.0.10", Manufacturer: "HP", Serial: "DUPLICATE"},
		{Host: "10.0.0.11", Manufacturer: "HP", Serial: "DUPLICATE"},
		{Host: "10.0.0.12", Manufacturer: "Ricoh", Serial: "UNIQUE"},
	}
	ambiguous := ambiguousDiscoverySerials(found)
	if !ambiguous["DUPLICATE"] || ambiguous["UNIQUE"] {
		t.Fatalf("ambiguous serials = %v", ambiguous)
	}
}

func TestDeviceMetadataCorrectionReusesExistingDeviceAtSameHostAndSerial(t *testing.T) {
	existing := &device{
		serial: "SERIAL-1", host: "192.0.2.80", lastStatusFP: "preserved",
	}
	devices := map[string]*device{deviceKey("", existing.serial): existing}

	key, got := deviceAtHostWithSerialLocked(devices, "192.0.2.80", "SERIAL-1")
	if key != deviceKey("", existing.serial) || got != existing || got.lastStatusFP != "preserved" {
		t.Fatalf("metadata correction lookup = %q, %+v", key, got)
	}
	if _, got := deviceAtHostWithSerialLocked(devices, "192.0.2.81", "SERIAL-1"); got != nil {
		t.Fatal("same serial at a different host was merged")
	}
}

func TestDiscoveryHostsScopeCap(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{
		CIDRs:     []string{"10.0.0.0/24"},
		Discovery: config.DiscoveryConfig{MaxHosts: 10},
	}
	hosts := a.planDiscoveryWindow(a.effectiveCIDRs()).hosts
	if len(hosts) != 10 {
		t.Fatalf("scope cap must bound the sweep to MaxHosts=10, got %d", len(hosts))
	}
}

func TestDiscoveryHostsUsesBroadIPv6PrefixOnlyAsDNSServiceScope(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{
		CIDRs:     []string{"fd00::/64", "fd00::10", "fd00::20/126"},
		Discovery: config.DiscoveryConfig{MaxHosts: 10},
	}
	hosts := a.planDiscoveryWindow(a.effectiveCIDRs()).hosts
	want := []string{"fd00::10", "fd00::20", "fd00::21", "fd00::22", "fd00::23"}
	if !slices.Equal(hosts, want) {
		t.Fatalf("planDiscoveryWindow hosts = %v, want %v", hosts, want)
	}
}

func TestNextBackoff(t *testing.T) {
	if got := nextBackoff(0); got != minBackoff {
		t.Fatalf("first backoff = %s, want %s", got, minBackoff)
	}
	if got := nextBackoff(minBackoff); got != 2*minBackoff {
		t.Fatalf("second backoff = %s, want %s", got, 2*minBackoff)
	}
	if got := nextBackoff(maxBackoff); got != maxBackoff {
		t.Fatalf("backoff must saturate at %s, got %s", maxBackoff, got)
	}
	for i := 0; i < 100; i++ {
		j := jitterDuration(time.Minute)
		if j < 48*time.Second || j > 72*time.Second {
			t.Fatalf("jitter out of +/-20%% band: %s", j)
		}
	}
}

func TestVerifyIdentityReprovesPantumPrivateSerial(t *testing.T) {
	a := newTestAgent(t)
	session := &customSerialSession{oid: "1.3.6.1.4.1.40093.1.1.1.5", value: "CH3A000776"}
	d := &device{serial: "CH3A000776", host: "10.0.0.77", manufacturer: "Pantum"}
	if !a.verifyIdentity(session, d, collectorPlan{}) {
		t.Fatal("Pantum private serial was not accepted as poll-time identity")
	}
	d.serial = "OTHER"
	if a.verifyIdentity(session, d, collectorPlan{}) {
		t.Fatal("Pantum serial mismatch was accepted")
	}
}
