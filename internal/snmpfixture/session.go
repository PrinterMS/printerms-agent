package snmpfixture

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type Session struct {
	scalars map[string]snmp.PDU
	walks   map[string][]snmp.PDU
}

func NewSession(fixture Fixture) (*Session, error) {
	if err := fixture.Validate(); err != nil {
		return nil, err
	}
	session := &Session{scalars: make(map[string]snmp.PDU), walks: make(map[string][]snmp.PDU)}
	for _, binding := range fixture.Scalars {
		pdu, err := binding.pdu()
		if err != nil {
			return nil, fmt.Errorf("decode scalar %s: %w", binding.OID, err)
		}
		session.scalars[normalizeOID(binding.OID)] = pdu
	}
	for _, walk := range fixture.Walks {
		pdus := make([]snmp.PDU, 0, len(walk.Bindings))
		for _, binding := range walk.Bindings {
			pdu, err := binding.pdu()
			if err != nil {
				return nil, fmt.Errorf("decode walk %s: %w", walk.Root, err)
			}
			pdus = append(pdus, pdu)
		}
		session.walks[normalizeOID(walk.Root)] = pdus
	}
	return session, nil
}

func (s *Session) Get(oids []string) ([]snmp.PDU, error) {
	out := make([]snmp.PDU, 0, len(oids))
	for _, oid := range oids {
		if pdu, ok := s.scalars[normalizeOID(oid)]; ok {
			out = append(out, clonePDU(pdu))
		}
	}
	return out, nil
}

func (s *Session) Walk(root string) ([]snmp.PDU, error) {
	return clonePDUs(s.walks[normalizeOID(root)]), nil
}

func (s *Session) Close() error { return nil }

type Recorder struct {
	base    snmp.Session
	mu      sync.Mutex
	scalars map[string]snmp.PDU
	walks   map[string][]snmp.PDU
}

func NewRecorder(base snmp.Session) *Recorder {
	return &Recorder{base: base, scalars: make(map[string]snmp.PDU), walks: make(map[string][]snmp.PDU)}
}

func (r *Recorder) Get(oids []string) ([]snmp.PDU, error) {
	pdus, err := r.base.Get(oids)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	for _, pdu := range pdus {
		r.scalars[normalizeOID(pdu.OID)] = clonePDU(pdu)
	}
	r.mu.Unlock()
	return pdus, nil
}

func (r *Recorder) Walk(root string) ([]snmp.PDU, error) {
	pdus, err := r.base.Walk(root)
	if err != nil {
		return nil, err
	}
	cloned := clonePDUs(pdus)
	r.mu.Lock()
	r.walks[normalizeOID(root)] = cloned
	r.mu.Unlock()
	return pdus, nil
}

func (r *Recorder) Close() error { return r.base.Close() }

func (r *Recorder) Fixture(id string, device Device, capturedAt time.Time, sensitiveValues ...string) Fixture {
	r.mu.Lock()
	defer r.mu.Unlock()
	fixture := Fixture{
		SchemaVersion: SchemaVersion,
		ID:            id,
		Evidence:      Evidence{Level: "captured", CapturedAt: capturedAt.UTC().Format(time.RFC3339), Notes: "DRAFT: independently verify expectations and review all strings before certification."},
		Device:        device,
	}
	binding := func(pdu snmp.PDU) Binding {
		return bindingFromPDU(redactPDU(pdu, device.Serial, sensitiveValues))
	}
	for _, pdu := range r.scalars {
		fixture.Scalars = append(fixture.Scalars, binding(pdu))
	}
	sortBindings(fixture.Scalars)
	for root, pdus := range r.walks {
		walk := Walk{Root: root, Bindings: make([]Binding, 0, len(pdus))}
		for _, pdu := range pdus {
			walk.Bindings = append(walk.Bindings, binding(pdu))
		}
		sortBindings(walk.Bindings)
		fixture.Walks = append(fixture.Walks, walk)
	}
	sort.Slice(fixture.Walks, func(i, j int) bool { return fixture.Walks[i].Root < fixture.Walks[j].Root })
	return fixture
}

func redactPDU(pdu snmp.PDU, replacement string, sensitiveValues []string) snmp.PDU {
	out := clonePDU(pdu)
	if out.IsInt {
		return out
	}
	value := string(out.Bytes)
	for _, sensitive := range sensitiveValues {
		if sensitive != "" {
			value = strings.ReplaceAll(value, sensitive, replacement)
		}
	}
	out.Bytes = []byte(value)
	return out
}

func clonePDU(pdu snmp.PDU) snmp.PDU {
	out := pdu
	out.Bytes = append([]byte(nil), pdu.Bytes...)
	return out
}

func clonePDUs(pdus []snmp.PDU) []snmp.PDU {
	out := make([]snmp.PDU, len(pdus))
	for i, pdu := range pdus {
		out[i] = clonePDU(pdu)
	}
	return out
}

// ADR-0648
func (s *Session) WalkTyped(req snmp.WalkRequest) (snmp.WalkResult, error) {
	return snmp.WalkValues(s.view(), req), nil
}

// ADR-0648
func (s *Session) GetTyped(oids []string) ([]snmp.Value, error) {
	byOID := map[string]snmp.Value{}
	for _, value := range s.view() {
		byOID[value.OID] = value
	}
	var out []snmp.Value
	for _, oid := range oids {
		if value, ok := byOID[normalizeOID(oid)]; ok {
			out = append(out, value)
			delete(byOID, value.OID)
		}
	}
	return out, nil
}

func (s *Session) view() []snmp.Value {
	seen := map[string]bool{}
	var out []snmp.Value
	add := func(pdu snmp.PDU) {
		if !seen[pdu.OID] {
			seen[pdu.OID] = true
			out = append(out, snmp.ValueFromPDU(clonePDU(pdu)))
		}
	}
	for _, pdu := range s.scalars {
		add(pdu)
	}
	for _, pdus := range s.walks {
		for _, pdu := range pdus {
			add(pdu)
		}
	}
	return out
}
