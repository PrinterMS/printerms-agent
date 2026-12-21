package golden

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type Printer struct {
	mu     sync.Mutex
	values []snmp.PDU
	byOID  map[string]snmp.PDU
	asked  Requests
}

type Requests struct {
	Gets       map[string]bool
	Walks      map[string]bool
	TypedGets  map[string]bool
	TypedWalks map[string]bool
}

func NewPrinter(values []snmp.PDU) *Printer {
	p := &Printer{byOID: map[string]snmp.PDU{}, asked: Requests{
		Gets: map[string]bool{}, Walks: map[string]bool{}, TypedGets: map[string]bool{}, TypedWalks: map[string]bool{},
	}}
	for _, value := range values {
		value.OID = trimDot(value.OID)
		if _, exists := p.byOID[value.OID]; exists {
			continue
		}
		p.byOID[value.OID] = value
		p.values = append(p.values, value)
	}
	slices.SortFunc(p.values, func(a, b snmp.PDU) int { return CompareOIDs(a.OID, b.OID) })
	return p
}

func (p *Printer) Asked() Requests {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Requests{
		Gets: maps.Clone(p.asked.Gets), Walks: maps.Clone(p.asked.Walks),
		TypedGets: maps.Clone(p.asked.TypedGets), TypedWalks: maps.Clone(p.asked.TypedWalks),
	}
}

func (p *Printer) Get(oids []string) ([]snmp.PDU, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []snmp.PDU
	for _, oid := range oids {
		oid = trimDot(oid)
		p.asked.Gets[oid] = true
		if value, ok := p.byOID[oid]; ok {
			out = append(out, clonePDU(value))
		}
	}
	return out, nil
}

func (p *Printer) Walk(root string) ([]snmp.PDU, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked.Walks[trimDot(root)] = true
	return p.Subtree(root), nil
}

func (p *Printer) Close() error { return nil }

func (p *Printer) GetTyped(oids []string) ([]snmp.Value, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []snmp.Value
	seen := map[string]bool{}
	for _, oid := range oids {
		oid = trimDot(oid)
		p.asked.TypedGets[oid] = true
		if value, ok := p.byOID[oid]; ok && !seen[oid] {
			seen[oid] = true
			out = append(out, snmp.ValueFromPDU(clonePDU(value)))
		}
	}
	return out, nil
}

func (p *Printer) WalkTyped(req snmp.WalkRequest) (snmp.WalkResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked.TypedWalks[trimDot(req.Root)] = true
	values := make([]snmp.Value, 0, len(p.values))
	for _, value := range p.values {
		values = append(values, snmp.ValueFromPDU(clonePDU(value)))
	}
	return snmp.WalkValues(values, req), nil
}

func (p *Printer) Subtree(root string) []snmp.PDU {
	root = trimDot(root)
	var out []snmp.PDU
	for _, value := range p.values {
		if strings.HasPrefix(value.OID, root+".") {
			out = append(out, clonePDU(value))
		}
	}
	if len(out) == 0 {
		if value, ok := p.byOID[root]; ok {
			out = append(out, clonePDU(value))
		}
	}
	return out
}

func (p *Printer) Lookup(oid string) (snmp.PDU, bool) {
	value, ok := p.byOID[trimDot(oid)]
	return clonePDU(value), ok
}

func CompareOIDs(a, b string) int {
	as, bs := strings.Split(trimDot(a), "."), strings.Split(trimDot(b), ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, xErr := strconv.ParseUint(as[i], 10, 64)
		y, yErr := strconv.ParseUint(bs[i], 10, 64)
		if xErr != nil || yErr != nil {
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
			continue
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(as), len(bs))
}

func trimDot(oid string) string { return strings.TrimPrefix(oid, ".") }

func clonePDU(value snmp.PDU) snmp.PDU {
	value.Bytes = slices.Clone(value.Bytes)
	return value
}
