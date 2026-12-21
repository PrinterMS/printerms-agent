package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

var errProbe = errors.New("request timeout")

type failingSession struct {
	mapSession
	fail []string
}

func (s failingSession) Get(oids []string) ([]snmp.PDU, error) {
	for _, oid := range oids {
		if slices.Contains(s.fail, oid) {
			return nil, errProbe
		}
	}
	return s.mapSession.Get(oids)
}

func (s failingSession) Walk(root string) ([]snmp.PDU, error) {
	if slices.Contains(s.fail, root) {
		return nil, errProbe
	}
	return s.mapSession.Walk(root)
}

func withoutPrefixes(mib map[string]snmp.PDU, prefixes []string) map[string]snmp.PDU {
	for oid := range mib {
		for _, prefix := range prefixes {
			if oid == prefix || strings.HasPrefix(oid, prefix+".") {
				delete(mib, oid)
			}
		}
	}
	return mib
}

const (
	pR   = "1.3.6.1.4.1.367.3.2.1.2.19."
	pK   = "1.3.6.1.4.1.1347.42.3.1.2.1.1."
	pH   = "1.3.6.1.4.1.11.2.3.9.4.2.1."
	pC   = "1.3.6.1.4.1.1602.1.11.1.4.1.4"
	pKM  = "1.3.6.1.4.1.18334.1.1.1.5.7.2."
	pO   = "1.3.6.1.4.1.2001.1.1.1.1.100.1.1.1"
	pLT  = "1.3.6.1.4.1.641.6.4.2.1.1.2"
	pLV  = "1.3.6.1.4.1.641.6.4.2.1.1.4"
	pSh  = "1.3.6.1.4.1.2385.1.1.19.2.1.3"
	pBr  = "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.10.0"
	pBrV = "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.54.2.2.1.3"
	pBrT = "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.54.2.2.1.2"
	pEM  = "1.3.6.1.4.1.1248.1.2.2.27.1.1.3.1.1"
	pEC  = "1.3.6.1.4.1.1248.1.2.2.27.1.1.4.1.1"
	pP   = "1.3.6.1.4.1.40093.1.1.3.12"
	pX   = testXeroxValueCol
	pIS  = "1.3.6.1.4.1.55555.1.1"
	pIV  = "1.3.6.1.4.1.55555.1.2"
	pSc  = "1.3.6.1.4.1.55555.2.1.0"
)

func brotherBlob(items ...[2]int64) snmp.PDU {
	var b []byte
	for _, item := range items {
		b = append(b, byte(item[0]), 1, 4)
		b = binary.BigEndian.AppendUint32(b, uint32(item[1]))
	}
	return snmp.BytesPDU(pBr, append(b, 0xff))
}

type probeCase struct {
	name, maker, kind string
	unit              int64
	total, ippCount   int64
	fail              []string
	drop              []string
	cells             func(n int64) []snmp.PDU
	signedMono        bool
	indexed           *modeldefs.IndexedCounterDefinition
	scalar            *modeldefs.ScalarCounterDefinition
}

func lexmarkRows(rows ...[2]int64) []snmp.PDU {
	var out []snmp.PDU
	for i, r := range rows {
		s := "." + strconv.Itoa(i+1)
		out = append(out, snmp.IntPDU(pLT+s, r[0]), snmp.IntPDU(pLV+s, r[1]))
	}
	return out
}

func xeroxSplit(n int64) []snmp.PDU {
	return xeroxCells([]xeroxLabel{{"Black Impressions", 9000 + n}, {"Color Impressions", 4000}})
}

func ricohMono(n int64) []snmp.PDU { return ricohTypeCells([2]int64{609, 9000 + n}) }

func probeCases() []probeCase {
	const imp, sh = int64(7), int64(8)
	xL, xV := testXeroxLabelCol, testXeroxValueCol
	rT, rV := testRicohCounterTypeCol, testRicohCounterValueCol
	return []probeCase{
		{name: "xerox withheld, labels", maker: "Xerox", kind: "walk", unit: imp, total: 9000, fail: []string{xL},
			cells: func(n int64) []snmp.PDU {
				return xeroxCells([]xeroxLabel{{"Black Copied Impressions", 2500}, {"Black Printed Impressions", 6500 + n}})
			}},
		{name: "xerox split, values", maker: "Xerox", kind: "walk", unit: imp, total: 13000, fail: []string{xV}, cells: xeroxSplit},
		{name: "xerox split, sheets+ipp", maker: "Xerox", kind: "walk", unit: sh, total: 6100, ippCount: 12000, fail: []string{xL}, cells: xeroxSplit},
		{name: "xerox fixed mono, label color", maker: "Xerox", kind: "walk", unit: sh, total: 6100, fail: []string{xL},
			cells: func(n int64) []snmp.PDU {
				return append([]snmp.PDU{snmp.IntPDU(pX+".1.20.34", 9000+n)}, xeroxCells([]xeroxLabel{{"Color Impressions", 4000 + n}})...)
			}},
		{name: "ricoh split", maker: "Ricoh", kind: "walk", unit: imp, total: 13000, fail: []string{rT},
			cells: func(n int64) []snmp.PDU { return ricohTypeCells([2]int64{609, 9000 + n}, [2]int64{608, 4000}) }},
		{name: "ricoh sheets+ipp high", maker: "Ricoh", kind: "walk", unit: sh, total: 6100, ippCount: 12000, fail: []string{rV}, cells: ricohMono},
		{name: "ricoh sheets+ipp low", maker: "Ricoh", kind: "walk", unit: sh, total: 6100, ippCount: 2000, fail: []string{rT}, cells: ricohMono},
		{name: "ricoh mono equals total", maker: "Ricoh", kind: "walk", unit: imp, total: 9000, fail: []string{rT}, cells: ricohMono},
		{name: "ricoh signed, unitless", maker: "Ricoh", kind: "walk", total: 12000, signedMono: true, fail: []string{rT},
			cells: func(n int64) []snmp.PDU { return ricohTypeCells([2]int64{609, 9000 + n}, [2]int64{608, 4000}) }},
		{name: "lexmark no total+ipp", maker: "Lexmark", kind: "walk", ippCount: 12000, fail: []string{pLV},
			cells: func(n int64) []snmp.PDU { return lexmarkRows([2]int64{3, 9000 + n}, [2]int64{2, 9000 + n}) }},
		{name: "lexmark split", maker: "Lexmark", kind: "walk", unit: imp, total: 13000, fail: []string{pLT},
			cells: func(n int64) []snmp.PDU { return lexmarkRows([2]int64{3, 9000 + n}, [2]int64{4, 4000}) }},
		{name: "canon split", maker: "Canon", kind: "walk", unit: imp, total: 13000, fail: []string{pC},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pC+".101", 13000+n), snmp.IntPDU(pC+".108", 9000+n), snmp.IntPDU(pC+".122", 4000)}
			}},
		{name: "indexed split", maker: "Acme", kind: "walk", unit: imp, total: 13000, fail: []string{pIV},
			indexed: &modeldefs.IndexedCounterDefinition{
				SelectorOID: pIS, SelectorType: modeldefs.IndexedSelectorInteger, ValueOID: pIV, ValueType: modeldefs.ScalarValueInteger,
				Metrics: []modeldefs.IndexedCounterMetric{
					{Metric: "mono", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"1"}},
					{Metric: "color", Aggregation: modeldefs.ScalarAggregationFirst, Selectors: []string{"2"}},
				}},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pIS+".1", 1), snmp.IntPDU(pIV+".1", 9000+n), snmp.IntPDU(pIS+".2", 2), snmp.IntPDU(pIV+".2", 4000)}
			}},
		{name: "ricoh get", maker: "Ricoh", kind: "get", unit: imp, total: 13000, fail: []string{pR + "1.0"},
			cells: func(n int64) []snmp.PDU { return ricohTypeCells([2]int64{609, 9000 + n}, [2]int64{608, 4000}) }},
		{name: "xerox get", maker: "Xerox", kind: "get", unit: imp, total: 13000, fail: []string{pX + ".1.20.34"}, cells: xeroxSplit},
		{name: "kyocera get", maker: "Kyocera", kind: "get", unit: imp, total: 13000, fail: []string{pK + "1.1"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pK+"1.1", 9000+n), snmp.IntPDU(pK+"1.3", 4000)}
			}},
		{name: "hp get", maker: "HP", kind: "get", unit: imp, total: 13000, fail: []string{pH + "4.1.2.6.0"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pH+"4.1.2.6.0", 9000+n), snmp.IntPDU(pH+"4.1.2.7.0", 4000)}
			}},
		{name: "konica get", maker: "Konica Minolta", kind: "get", unit: imp, total: 9150, fail: []string{pKM + "1.1.0"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pKM+"2.1.5.1.2", 9000+n), snmp.IntPDU(pKM+"2.1.5.2.2", 0)}
			}},
		{name: "sharp get", maker: "Sharp", kind: "get", unit: imp, total: 13000, fail: []string{pSh + ".5.4.61"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pSh+".5.4.61", 9000+n), snmp.IntPDU(pSh+".5.4.63", 4000)}
			}},
		{name: "brother get", maker: "Brother", kind: "get", unit: sh, total: 6100, ippCount: 12000, fail: []string{pBr},
			cells: func(n int64) []snmp.PDU { return []snmp.PDU{brotherBlob([2]int64{0, 9000 + n})} }},
		{name: "epson get", maker: "Epson", kind: "get", unit: imp, total: 13000, fail: []string{pEM},
			cells: func(n int64) []snmp.PDU { return []snmp.PDU{snmp.IntPDU(pEM, 9000+n), snmp.IntPDU(pEC, 4000)} }},
		{name: "scalar get", maker: "Acme", kind: "get", unit: imp, total: 13000, fail: []string{pSc},
			scalar: &modeldefs.ScalarCounterDefinition{Metrics: []modeldefs.ScalarCounterMetric{
				{Metric: "mono", Aggregation: modeldefs.ScalarAggregationFirst, ValueType: modeldefs.ScalarValueInteger, OIDs: []string{pSc}},
			}},
			cells: func(n int64) []snmp.PDU { return []snmp.PDU{snmp.IntPDU(pSc, 9000+n)} }},
		{name: "pantum get+ipp", maker: "Pantum", kind: "get", unit: imp, total: -1, ippCount: 12000, fail: []string{pP},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 0), snmp.IntPDU(pP, 9000+n)}
			}},
		{name: "oki get", maker: "OKI", kind: "get", unit: imp, total: 9000, fail: []string{pO + ".3.1"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.StrPDU(pO+".2.1", "Engine"), snmp.StrPDU(pO+".3.1", strconv.FormatInt(9000+n, 10)),
					snmp.StrPDU(pO+".5.1", "Impressions")}
			}},
		{name: "standard total get+ipp", maker: "Acme", kind: "standard", unit: imp, total: 9000, ippCount: 12000, fail: []string{snmp.OIDPrtMarkerLifeCount},
			cells: func(int64) []snmp.PDU { return nil }},
		{name: "hp scan duplex", maker: "HP", kind: "scan", unit: imp, total: 9000, fail: []string{pH + "1.16.2.1.3"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pH+"1.16.2.1.1.2.0", 3000+n), snmp.IntPDU(pH+"1.16.2.1.3.2.0", 2000)}
			}},
		{name: "brother scan type", maker: "Brother", kind: "scan", unit: imp, total: 9000, fail: []string{pBrT},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{brotherBlob([2]int64{0, 9000 + n}), snmp.IntPDU(pBrT+".1", 2), snmp.IntPDU(pBrV+".1", 5000+n), snmp.IntPDU(pBrT+".2", 4), snmp.IntPDU(pBrV+".2", 5000+n)}
			}},
		{name: "xerox fixed rows, scan lost", maker: "Xerox", kind: "scan", unit: imp, total: 13000, fail: []string{xL},
			cells: func(n int64) []snmp.PDU {
				return append([]snmp.PDU{snmp.IntPDU(pX+".1.20.34", 9000+n), snmp.IntPDU(pX+".1.20.33", 4000)}, xeroxCells([]xeroxLabel{{"Email Images Sent", 5000 + n}})...)
			}},
		{name: "sharp scan lost", maker: "Sharp", kind: "scan", unit: imp, total: 13000, fail: []string{"1.3.6.1.4.1.2385.1.1.19.2.1.4"},
			cells: func(n int64) []snmp.PDU {
				name := "1.3.6.1.4.1.2385.1.1.19.2.1.4.7.1"
				return []snmp.PDU{snmp.IntPDU(pSh+".5.4.61", 9000+n), snmp.IntPDU(pSh+".5.4.63", 4000), snmp.StrPDU(name, "Scan to E-mail/FTP"), snmp.IntPDU(pSh+".7.1", 5000+n)}
			}},
		{name: "lexmark scan lost", maker: "Lexmark", kind: "scan", unit: imp, total: 9000, fail: []string{"1.3.6.1.4.1.641.6.4.3.1.1.4"},
			cells: func(n int64) []snmp.PDU {
				return append(lexmarkRows([2]int64{3, 9000 + n}), snmp.IntPDU("1.3.6.1.4.1.641.6.4.3.1.1.4.1", 5000+n))
			}},
		{name: "ricoh table answers empty", maker: "Ricoh", kind: "empty", unit: imp, total: 13000, drop: []string{rT},
			cells: func(n int64) []snmp.PDU { return ricohTypeCells([2]int64{609, 9000 + n}, [2]int64{608, 4000}) }},
		{name: "kyocera color cell missing", maker: "Kyocera", kind: "empty", unit: imp, total: 13000, drop: []string{pK + "1.3"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pK+"1.1", 9000+n), snmp.IntPDU(pK+"1.3", 4000)}
			}},
		{name: "standard total missing, vendor total", maker: "Ricoh", kind: "empty", unit: imp, total: 13000, drop: []string{snmp.OIDPrtMarkerLifeCount},
			cells: func(n int64) []snmp.PDU {
				return append(ricohTypeCells([2]int64{609, 9000 + n}, [2]int64{608, 4000}), snmp.IntPDU(pR+"1.0", 13500+n))
			}},
		{name: "hp adf+flatbed, flatbed missing", maker: "HP", kind: "scan", unit: imp, total: 13000, drop: []string{pH + "2.2.1.74.0"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pH+"4.1.2.6.0", 9000+n), snmp.IntPDU(pH+"4.1.2.7.0", 4000), snmp.IntPDU(pH+"2.2.1.44.0", 3000+n), snmp.IntPDU(pH+"2.2.1.74.0", 1000)}
			}},
		{name: "hp scalars missing, size tables", maker: "HP", kind: "scan", unit: imp, total: 13000, drop: []string{pH + "2.2.1.44.0", pH + "2.2.1.74.0"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pH+"4.1.2.6.0", 9000+n), snmp.IntPDU(pH+"4.1.2.7.0", 4000), snmp.IntPDU(pH+"2.2.1.44.0", 3000+n),
					snmp.IntPDU(pH+"2.2.1.74.0", 1000), snmp.IntPDU(pH+"1.16.2.1.1.2.0", 900), snmp.IntPDU(pH+"1.16.2.1.3.2.0", 50)}
			}},
		{name: "brother type column empty", maker: "Brother", kind: "scan", unit: imp, total: 9000, drop: []string{pBrT},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{brotherBlob([2]int64{0, 9000 + n}), snmp.IntPDU(pBrT+".1", 2), snmp.IntPDU(pBrV+".1", 5000+n), snmp.IntPDU(pBrT+".2", 4), snmp.IntPDU(pBrV+".2", 5000+n)}
			}},
		{name: "sharp send total missing, per color", maker: "Sharp", kind: "scan", unit: imp, total: 13000, drop: []string{pSh + ".7.1", "1.3.6.1.4.1.2385.1.1.19.2.1.4.7.1"},
			cells: func(n int64) []snmp.PDU {
				names := "1.3.6.1.4.1.2385.1.1.19.2.1.4"
				return []snmp.PDU{snmp.IntPDU(pSh+".5.4.61", 9000+n), snmp.IntPDU(pSh+".5.4.63", 4000),
					snmp.StrPDU(names+".7.1", "Scan to E-mail/FTP"), snmp.IntPDU(pSh+".7.1", 5000+n),
					snmp.StrPDU(names+".7.2", "B/W Scanner Count"), snmp.IntPDU(pSh+".7.2", 1200)}
			}},
		{name: "konica scans scalar missing, cell", maker: "Konica Minolta", kind: "scan", unit: imp, total: 9150, drop: []string{pKM + "1.5.0"},
			cells: func(n int64) []snmp.PDU {
				return []snmp.PDU{snmp.IntPDU(pKM+"1.1.0", 9150+n), snmp.IntPDU(pKM+"2.1.5.1.2", 9000+n), snmp.IntPDU(pKM+"2.1.5.2.2", 0),
					snmp.IntPDU(pKM+"1.5.0", 5000+n), snmp.IntPDU(pKM+"3.1.5.1", 700)}
			}},
	}
}

func probeRun(t *testing.T, c probeCase, n int64, fail bool) *proto.CounterReading {
	t.Helper()
	a := newTestAgent(t)
	d := &device{manufacturer: c.maker, model: "Probe 5000", serial: testSelSerial, host: "192.0.2.90", sysObjectID: "1.3.6.1.4.1.55555.9"}
	if c.signedMono || c.indexed != nil || c.scalar != nil {
		def := modeldefs.Definition{ID: "probe", Priority: 10, Manufacturer: c.maker, ModelPattern: `^Probe 5000$`,
			SysObjectIDPrefix: "1.3.6.1.4.1.55555", CounterStrategy: "builtin:ricoh", TotalIsMono: c.signedMono,
			TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard"}
		if c.indexed != nil {
			def.CounterStrategy, def.IndexedCounter = modeldefs.CounterStrategyIndexedV1, c.indexed
		}
		if c.scalar != nil {
			def.CounterStrategy, def.ScalarCounter = modeldefs.CounterStrategyScalarV1, c.scalar
		}
		a.modelDefinitions = installedAgentTestStore(t, time.Now().UTC(), "probe-v1", []modeldefs.Definition{def})
	}
	a.devices[d.serial] = d
	poll := func(n int64, fail bool) *proto.CounterReading {
		total := c.total
		if total > 0 {
			total += n
		}
		mib := counterMIB(total, c.unit, c.cells(n)...)
		s := failingSession{mapSession: mapSession(mib)}
		if fail {
			s.fail = c.fail
			s.mapSession = withoutPrefixes(mib, c.drop)
		}
		a.dialFn = func(*device) (snmp.Session, error) { return s, nil }
		a.ippTargetCounterFn = func(context.Context, printeripp.Target, string) (printeripp.Snapshot, error) {
			if c.ippCount == 0 {
				return printeripp.Snapshot{}, errProbe
			}
			v := c.ippCount + n
			return printeripp.Snapshot{Serial: testSelSerial, Counter: &v}, nil
		}
		before := len(batchesOfKind(t, a, proto.KindCounters))
		a.pollCountersFor(context.Background(), []*device{d}, true)
		batches := batchesOfKind(t, a, proto.KindCounters)
		if len(batches) == before {
			return nil
		}
		return &batches[len(batches)-1].Counters[0]
	}
	poll(0, false)
	return poll(n, fail)
}

func probeBW(r *proto.CounterReading) *int64 {
	if r == nil {
		return nil
	}
	if r.Mono == nil && r.Color == nil && r.Total != nil && !r.HasSplit && r.TotalUnit == proto.CounterUnitImpressions {
		return r.Total
	}
	return r.Mono
}

func probeSame(a, b *int64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func probeShow(p *int64) any {
	if p == nil {
		return "none"
	}
	return *p
}

// ADR-0071
func TestFailedReadNeverSwitchesTheBilledMeter(t *testing.T) {
	for _, c := range probeCases() {
		t.Run(c.kind+"/"+c.name, func(t *testing.T) {
			failed, healthy := probeRun(t, c, 100, true), probeRun(t, c, 100, false)
			got, want := probeBW(failed), probeBW(healthy)
			if got != nil && !probeSame(got, want) {
				t.Errorf("B&W switched: healthy=%v failed=%v (has_split=%v unit=%q)", probeShow(want), probeShow(got), failed.HasSplit, failed.TotalUnit)
			}
			if got != nil && healthy.Color != nil && failed.Color == nil {
				t.Errorf("B&W billable without color: healthy color=%v", probeShow(healthy.Color))
			}
			if failed != nil && failed.Color != nil && !probeSame(failed.Color, healthy.Color) {
				t.Errorf("color switched: healthy=%v failed=%v", probeShow(healthy.Color), probeShow(failed.Color))
			}
			if failed != nil && failed.Scan != nil && !probeSame(failed.Scan, healthy.Scan) {
				t.Errorf("scan switched: healthy=%v failed=%v", probeShow(healthy.Scan), probeShow(failed.Scan))
			}
		})
	}
}
