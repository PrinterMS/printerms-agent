package snmp

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"strings"
)

var (
	errInvalidScalarResponse = errors.New("scalar GET returned duplicate or unrequested bindings")
	errInvalidWalkResponse   = errors.New("walk returned duplicate or out-of-subtree bindings")
	// ADR-0117
	ErrWalkLimit = errors.New("SNMP walk row or size limit reached")
)

type PDU struct {
	OID   string
	Int   int64
	IsInt bool
	IsOID bool
	Bytes []byte
}

func (p PDU) String() string {
	return strings.TrimRight(string(p.Bytes), "\x00")
}

func IntPDU(oid string, v int64) PDU { return PDU{OID: oid, Int: v, IsInt: true} }

func StrPDU(oid, v string) PDU { return PDU{OID: oid, Bytes: []byte(v)} }

func OIDPDU(oid, v string) PDU { return PDU{OID: oid, Bytes: []byte(v), IsOID: true} }

func BytesPDU(oid string, v []byte) PDU { return PDU{OID: oid, Bytes: v} }

type Session interface {
	Get(oids []string) ([]PDU, error)
	Walk(rootOID string) ([]PDU, error)
	Close() error
}

// ADR-0117
func strictGet(sess Session, oids []string) ([]PDU, error) {
	pdus, err := sess.Get(oids)
	if err != nil {
		return nil, err
	}
	if !validScalarResponse(pdus, oids) {
		return nil, errInvalidScalarResponse
	}
	return pdus, nil
}

// ADR-0117
func strictWalk(sess Session, root string) ([]PDU, error) {
	pdus, err := sess.Walk(root)
	if err != nil && !errors.Is(err, ErrWalkLimit) {
		return pdus, err
	}
	if !validWalkResponse(root, pdus) {
		return nil, errInvalidWalkResponse
	}
	if errors.Is(err, ErrWalkLimit) || len(pdus) >= maxWalkRows {
		return pdus, ErrWalkLimit
	}
	return pdus, nil
}

func validScalarResponse(pdus []PDU, requested []string) bool {
	expected := make(map[string]struct{}, len(requested))
	for _, oid := range requested {
		expected[strings.TrimPrefix(oid, ".")] = struct{}{}
	}
	seen := make(map[string]struct{}, len(pdus))
	for i := range pdus {
		oid := strings.TrimPrefix(pdus[i].OID, ".")
		if _, ok := expected[oid]; !ok {
			return false
		}
		if _, duplicate := seen[oid]; duplicate {
			return false
		}
		seen[oid] = struct{}{}
	}
	return true
}

func validWalkResponse(root string, pdus []PDU) bool {
	root = strings.TrimPrefix(root, ".")
	seen := make(map[string]struct{}, len(pdus))
	for i := range pdus {
		oid := strings.TrimPrefix(pdus[i].OID, ".")
		if !canonicalNumericOID(oid) || !strings.HasPrefix(oid, root+".") {
			return false
		}
		if _, duplicate := seen[oid]; duplicate {
			return false
		}
		seen[oid] = struct{}{}
	}
	return true
}

func canonicalNumericOID(oid string) bool {
	if oid == "" {
		return false
	}
	for _, arc := range strings.Split(oid, ".") {
		if arc == "" || (len(arc) > 1 && arc[0] == '0') {
			return false
		}
		for _, character := range arc {
			if character < '0' || character > '9' {
				return false
			}
		}
	}
	return true
}

func firstByOID(pdus []PDU, oid string) (PDU, bool) {
	for _, p := range pdus {
		if p.OID == oid || strings.TrimPrefix(p.OID, ".") == oid {
			return p, true
		}
	}
	return PDU{}, false
}

func indexBySuffix(prefix string, pdus []PDU) map[string]PDU {
	out := map[string]PDU{}
	for _, p := range pdus {
		oid := strings.TrimPrefix(p.OID, ".")
		if suffix, ok := strings.CutPrefix(oid, strings.TrimPrefix(prefix, ".")+"."); ok {
			out[suffix] = p
		}
	}
	return out
}

func sortedSuffixes(m map[string]PDU) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareDottedIndex)
	return keys
}

func compareDottedIndex(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		an, aerr := strconv.ParseUint(as[i], 10, 64)
		bn, berr := strconv.ParseUint(bs[i], 10, 64)
		if aerr == nil && berr == nil {
			if c := cmp.Compare(an, bn); c != 0 {
				return c
			}
			continue
		}
		if c := strings.Compare(as[i], bs[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(as), len(bs))
}

type walkMemo struct {
	Session
	walks map[string]cachedWalk
}

type cachedWalk struct {
	pdus []PDU
	err  error
}

func memoizeWalks(sess Session) Session {
	if _, ok := sess.(*walkMemo); ok {
		return sess
	}
	return &walkMemo{Session: sess, walks: map[string]cachedWalk{}}
}

func (m *walkMemo) Walk(root string) ([]PDU, error) {
	if cached, ok := m.walks[root]; ok {
		return slices.Clone(cached.pdus), cached.err
	}
	pdus, err := m.Session.Walk(root)
	m.walks[root] = cachedWalk{pdus: slices.Clone(pdus), err: err}
	return pdus, err
}
