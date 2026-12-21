package boundary

import (
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0648 ADR-0736
type EvidenceReader struct {
	g      *Guard
	proven bool
}

// ADR-0736
func (g *Guard) Evidence(printerMIBProven bool) *EvidenceReader {
	return &EvidenceReader{g: g, proven: printerMIBProven}
}

func (r *EvidenceReader) Allows(root string) bool { return r.g.allowsRoot(root, r.own) }

func (r *EvidenceReader) Identity() Identity {
	r.g.mu.Lock()
	defer r.g.mu.Unlock()
	return r.identity()
}

func (r *EvidenceReader) EnterpriseRoots() []EnterpriseRoot {
	r.g.mu.Lock()
	defer r.g.mu.Unlock()
	return r.own()
}

// ADR-0736
func (r *EvidenceReader) identity() Identity {
	id := r.g.learn.current()
	id.Printer = r.proven || r.g.learn.answered
	return id
}

func (r *EvidenceReader) own() []EnterpriseRoot {
	return r.g.policy.Enterprise(r.identity(), r.g.enterprise)
}

// ADR-0648
func (r *EvidenceReader) Walk(req snmp.WalkRequest) (snmp.WalkResult, error) {
	root, err := ParseOID(req.Root)
	if err != nil || !r.admit("walk", req.Root, false) {
		return snmp.WalkResult{}, ErrOutsideBoundary
	}
	for _, deny := range r.g.policy.DenyRoots {
		if deny.Under(root) && !deny.Equal(root) {
			req.Skip = append(req.Skip, deny.String())
		}
	}
	var result snmp.WalkResult
	if typed, ok := r.g.inner.(snmp.TypedSession); ok {
		result, err = typed.WalkTyped(req)
	} else {
		result, err = snmp.WalkUntyped(r.g.inner, req)
	}
	result.Values = r.receive(result.Values, root)
	return result, err
}

// ADR-0648
func (r *EvidenceReader) Get(oids []string) ([]snmp.Value, error) {
	admitted := make([]string, 0, len(oids))
	for _, oid := range oids {
		if r.admit("get", oid, true) {
			admitted = append(admitted, oid)
		}
	}
	if len(admitted) == 0 {
		return nil, ErrOutsideBoundary
	}
	var values []snmp.Value
	var err error
	if typed, ok := r.g.inner.(snmp.TypedSession); ok {
		values, err = typed.GetTyped(admitted)
	} else {
		values, err = snmp.GetUntyped(r.g.inner, admitted)
	}
	return r.receive(values, nil), err
}

func (r *EvidenceReader) admit(op, text string, exact bool) bool {
	verdict := r.g.judgeRequest(text, exact, r.own)
	if verdict != Allowed {
		emit(Event{Mode: Enforce, Op: op, OID: text, Verdict: verdict}, r.g.observe)
	}
	return verdict == Allowed
}

func (r *EvidenceReader) receive(values []snmp.Value, root OID) []snmp.Value {
	return filterAnswers(r.g, values, root, false, r.own, func(value snmp.Value) (string, bool, []byte) {
		return value.OID, value.Type == snmp.TypeOID, value.Bytes
	})
}
