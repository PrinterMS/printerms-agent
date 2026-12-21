// ADR-0071
package agent

import (
	"context"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/meterstate"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type memoryPoller struct {
	t     *testing.T
	agent *Agent
	dev   *device
	ipp   *int64
}

func newMemoryPoller(t *testing.T, d *device) *memoryPoller {
	a := newTestAgent(t)
	a.devices[d.serial] = d
	p := &memoryPoller{t: t, agent: a, dev: d}
	a.ippTargetCounterFn = func(context.Context, printeripp.Target, string) (printeripp.Snapshot, error) {
		if p.ipp == nil {
			return printeripp.Snapshot{}, errProbe
		}
		return printeripp.Snapshot{Serial: d.serial, Counter: p.ipp}, nil
	}
	return p
}

func (p *memoryPoller) poll(s snmp.Session) *proto.CounterReading {
	p.t.Helper()
	p.agent.dialFn = func(*device) (snmp.Session, error) { return s, nil }
	before := len(batchesOfKind(p.t, p.agent, proto.KindCounters))
	p.agent.pollCountersFor(context.Background(), []*device{p.dev}, true)
	batches := batchesOfKind(p.t, p.agent, proto.KindCounters)
	if len(batches) == before {
		return nil
	}
	return &batches[len(batches)-1].Counters[0]
}

func probeDevice(maker string) *device {
	return &device{manufacturer: maker, model: "Probe 5000", serial: testSelSerial, host: "192.0.2.90", sysObjectID: "1.3.6.1.4.1.55555.9"}
}

func hpScanCells(n int64) []snmp.PDU {
	return []snmp.PDU{snmp.IntPDU(pH+"4.1.2.6.0", 9000+n), snmp.IntPDU(pH+"4.1.2.7.0", 4000),
		snmp.IntPDU(pH+"1.16.2.1.1.2.0", 3000+n), snmp.IntPDU(pH+"1.16.2.1.3.2.0", 2000)}
}

func TestMissingScanDoesNotWithholdTheBillableReading(t *testing.T) {
	p := newMemoryPoller(t, probeDevice("HP"))
	p.poll(mapSession(counterMIB(13000, 7, hpScanCells(0)...)))
	got := p.poll(failingSession{mapSession: mapSession(counterMIB(13100, 7, hpScanCells(100)...)), fail: []string{pH + "1.16.2.1.3"}})
	if got == nil || got.Mono == nil || *got.Mono != 9100 || got.Color == nil || *got.Color != 4000 {
		t.Fatalf("B&W and color must still upload: %+v", got)
	}
	if got.Scan != nil {
		t.Fatalf("a failed duplex column must give no scan, got %d", *got.Scan)
	}
}

func TestPrinterWithoutATableKeepsBillingItsTotal(t *testing.T) {
	p := newMemoryPoller(t, probeDevice("Ricoh"))
	for _, total := range []int64{9000, 9100} {
		got := p.poll(failingSession{mapSession: mapSession(counterMIB(total, 7)), fail: []string{testRicohCounterTypeCol}})
		if got == nil || got.Total == nil || *got.Total != total || got.HasSplit {
			t.Fatalf("total %d: %+v", total, got)
		}
	}
}

func TestWithheldReadStaysPendingForTheCatchUp(t *testing.T) {
	d := probeDevice("Ricoh")
	p := newMemoryPoller(t, d)
	split := func(n int64) []snmp.PDU { return ricohTypeCells([2]int64{609, 9000 + n}, [2]int64{608, 4000}) }
	p.poll(mapSession(counterMIB(13000, 7, split(0)...)))
	markCounterCatchupPending([]*device{d})
	if got := p.poll(failingSession{mapSession: mapSession(counterMIB(13100, 7, split(100)...)), fail: []string{testRicohCounterTypeCol}}); got != nil {
		t.Fatalf("a read without the remembered split uploaded %+v", got)
	}
	if !d.counterCatchupPending {
		t.Fatal("a withheld read must stay pending so the status catch-up retries it")
	}
	if got := p.poll(mapSession(counterMIB(13200, 7, split(200)...))); got == nil || got.Mono == nil || *got.Mono != 9200 {
		t.Fatalf("the retry must bill the remembered split: %+v", got)
	}
	if d.counterCatchupPending {
		t.Fatal("a billed read clears the pending flag")
	}
}

func TestCertifiedMonochromeTotalMissingWithholds(t *testing.T) {
	d := &device{manufacturer: "Ricoh", model: "RICOH IM 550", serial: testSelSerial, host: "192.0.2.90", sysObjectID: "1.3.6.1.4.1.367.1.1"}
	p := newMemoryPoller(t, d)
	cells := func(n int64) []snmp.PDU { return ricohTypeCells([2]int64{609, 8000 + n}) }
	if got := p.poll(mapSession(counterMIB(9000, 7, cells(0)...))); got == nil || got.Mono == nil || *got.Mono != 9000 {
		t.Fatalf("healthy certified read: %+v", got)
	}
	if got := p.poll(mapSession(withoutPrefixes(counterMIB(9100, 7, cells(100)...), []string{snmp.OIDPrtMarkerLifeCount}))); got != nil && got.Mono != nil {
		t.Fatalf("the subtotal billed in place of the missing total: %d", *got.Mono)
	}
}

func TestRememberedIPPTotalIsAskedAgain(t *testing.T) {
	p := newMemoryPoller(t, probeDevice("Acme"))
	ipp := int64(12000)
	p.ipp = &ipp
	if got := p.poll(mapSession(counterMIB(0, 0))); got == nil || got.Total == nil || *got.Total != 12000 {
		t.Fatalf("IPP total: %+v", got)
	}
	ipp = 12100
	if got := p.poll(mapSession(counterMIB(9100, 7))); got == nil || got.Total == nil || *got.Total != 12100 {
		t.Fatalf("the remembered IPP total must stay the billed meter: %+v", got)
	}
	p.ipp = nil
	if got := p.poll(mapSession(counterMIB(9200, 7))); got != nil && got.Total != nil {
		t.Fatalf("the standard total stood in for IPP: %d", *got.Total)
	}
}

func TestSignedMonoTotalBillsWhenTheTableFails(t *testing.T) {
	c := probeCase{name: "signed mono", maker: "Ricoh", unit: 7, total: 9000, signedMono: true, fail: []string{testRicohCounterTypeCol},
		cells: func(n int64) []snmp.PDU { return ricohTypeCells([2]int64{609, 9000 + n}) }}
	got := probeRun(t, c, 100, true)
	if bw := probeBW(got); bw == nil || *bw != 9100 {
		t.Fatalf("signed mono total must keep billing: %+v", got)
	}
}

func TestMeterMemoryFollowsTheCounterRule(t *testing.T) {
	a := newTestAgent(t)
	a.rememberMeters("k", meterstate.Memory{Rule: "r1", Split: true, TotalSource: meterstate.TotalStandard})
	if got := a.meterMemoryFor("k", "r1"); !got.Split {
		t.Fatalf("same rule: %+v", got)
	}
	if got := a.meterMemoryFor("k", "r2"); got != (meterstate.Memory{Rule: "r2"}) {
		t.Fatalf("another rule must start over: %+v", got)
	}
}

func TestMeterMemorySurvivesARestart(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	d := probeDevice("Ricoh")
	p := newMemoryPoller(t, d)
	p.agent.cfg = cfg
	p.poll(mapSession(counterMIB(13000, 7, ricohTypeCells([2]int64{609, 9000}, [2]int64{608, 4000})...)))
	loaded, err := cfg.LoadMeterMemory()
	if err != nil {
		t.Fatal(err)
	}
	got := loaded[deviceKey(d.manufacturer, d.serial)]
	if !got.Split || !got.Color || got.TotalSource != meterstate.TotalStandard || got.Rule == "" {
		t.Fatalf("persisted memory: %+v", got)
	}
}
