package snmp

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

type ValueType uint8

const (
	TypeInteger ValueType = iota + 1
	TypeCounter32
	TypeCounter64
	TypeGauge32
	TypeUnsigned32
	TypeTimeTicks
	TypeOctetString
	TypeOID
	TypeIPAddress
	TypeOpaque
	TypeBits
	TypeNsap
)

type Value struct {
	OID      string
	Type     ValueType
	Int      int64
	Overflow bool
	Bytes    []byte
}

func (v Value) Numeric() bool {
	switch v.Type {
	case TypeInteger, TypeCounter32, TypeCounter64, TypeGauge32, TypeUnsigned32, TypeTimeTicks:
		return true
	}
	return false
}

type WalkRequest struct {
	Root           string
	After          string
	Skip           []string
	Limit          int
	Deadline       time.Time
	Pause          time.Duration
	MaxRepetitions uint32
	Timeout        time.Duration
	Retries        int
	MaxTimeouts    int
}

type WalkResult struct {
	Values   []Value
	Complete bool
	Cut      bool
	Last     string
	Cursor   string
}

type TypedSession interface {
	WalkTyped(WalkRequest) (WalkResult, error)
	GetTyped(oids []string) ([]Value, error)
}

var ErrStoppedAnswering = errors.New("SNMP agent stopped answering")

// ADR-0648
func (s *GoSNMPSession) WalkTyped(req WalkRequest) (WalkResult, error) {
	if s.silentErr != nil {
		return WalkResult{}, s.requestError(s.silentErr)
	}
	restore := s.narrowTimeouts(req)
	defer restore()
	transport := walkTransport{
		getBulk: func(oid string, maxRepetitions uint32) (*gosnmp.SnmpPacket, error) {
			return s.trackAnswer(func() (*gosnmp.SnmpPacket, error) {
				return s.client.GetBulk([]string{oid}, 0, maxRepetitions)
			})
		},
		getNext: func(oid string) (*gosnmp.SnmpPacket, error) {
			return s.track(false, func() (*gosnmp.SnmpPacket, error) { return s.client.GetNext([]string{oid}) })
		},
	}
	if req.Pause > 0 {
		transport = pacedTransport(s.client.Context, transport, req.Pause)
	}
	maxRepetitions := s.client.MaxRepetitions
	if req.MaxRepetitions > 0 && req.MaxRepetitions < maxRepetitions {
		maxRepetitions = req.MaxRepetitions
	}
	result, err := walkTyped(transport, req, s.version != V1, maxRepetitions, time.Now)
	if err != nil {
		return result, s.requestError(err)
	}
	return result, nil
}

func (s *GoSNMPSession) narrowTimeouts(req WalkRequest) func() {
	timeout, retries := s.client.Timeout, s.client.Retries
	if req.Timeout > 0 && req.Timeout < timeout {
		s.client.Timeout = req.Timeout
	}
	if req.Timeout > 0 && req.Retries < retries {
		s.client.Retries = max(req.Retries, 0)
	}
	return func() { s.client.Timeout, s.client.Retries = timeout, retries }
}

// ADR-0648
func (s *GoSNMPSession) GetTyped(oids []string) ([]Value, error) {
	if s.silentErr != nil {
		return nil, s.requestError(s.silentErr)
	}
	requested := make(map[string]bool, len(oids))
	for _, oid := range oids {
		requested[strings.TrimPrefix(oid, ".")] = true
	}
	batches := [][]string{oids}
	if s.version == V1 {
		batches = make([][]string, 0, len(oids))
		for _, oid := range oids {
			batches = append(batches, []string{oid})
		}
	}
	var out []Value
	for _, batch := range batches {
		pkt, err := s.get(batch)
		if err != nil {
			return out, s.requestError(err)
		}
		if pkt == nil || (pkt.Error == gosnmp.NoSuchName && s.version == V1) {
			continue
		}
		if pkt.Error != gosnmp.NoError {
			return out, errors.New("snmp GET response error " + pkt.Error.String())
		}
		for _, v := range pkt.Variables {
			name := strings.TrimPrefix(v.Name, ".")
			if !requested[name] {
				continue
			}
			requested[name] = false
			if value, ok := typedValue(v); ok {
				out = append(out, value)
			}
		}
	}
	return out, nil
}

// ADR-0648
func walkTyped(transport walkTransport, req WalkRequest, bulk bool, maxRepetitions uint32, now func() time.Time) (WalkResult, error) {
	root := "." + strings.TrimPrefix(req.Root, ".")
	cursor := root
	if after := "." + strings.TrimPrefix(req.After, "."); req.After != "" && strings.HasPrefix(after, root+".") {
		cursor = after
	}
	skips := make([]string, 0, len(req.Skip))
	for _, skip := range req.Skip {
		skips = append(skips, "."+strings.TrimPrefix(skip, "."))
	}
	if maxRepetitions == 0 {
		maxRepetitions = 1
	}
	var result WalkResult
	useBulk, timeouts := bulk, 0
	for {
		if (req.Limit > 0 && len(result.Values) >= req.Limit) || (!req.Deadline.IsZero() && !now().Before(req.Deadline)) {
			result.Cut = true
			return result, nil
		}
		next, inside := pastSkipped(cursor, skips)
		if !inside || (next != root && !strings.HasPrefix(next, root+".")) {
			result.Complete = true
			return result, nil
		}
		cursor = next
		var pkt *gosnmp.SnmpPacket
		var err error
		if useBulk {
			pkt, err = transport.getBulk(cursor, maxRepetitions)
		} else {
			pkt, err = transport.getNext(cursor)
		}
		if err != nil {
			if errors.Is(err, ErrNoResponse) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return result, err
			}
			if isTimeout(err) {
				timeouts++
				if req.MaxTimeouts > 0 && timeouts >= req.MaxTimeouts {
					return result, errors.Join(ErrStoppedAnswering, err)
				}
			}
			if useBulk {
				useBulk = false
				continue
			}
			if isTimeout(err) {
				continue
			}
			return result, err
		}
		timeouts = 0
		if pkt == nil {
			return result, errors.New("snmp walk returned no response packet")
		}
		switch {
		case pkt.Error == gosnmp.TooBig && useBulk && maxRepetitions > 1:
			maxRepetitions /= 2
			continue
		case pkt.Error == gosnmp.NoSuchName && !useBulk:
			result.Complete = true
			return result, nil
		case pkt.Error != gosnmp.NoError && useBulk:
			useBulk = false
			continue
		case pkt.Error != gosnmp.NoError:
			return result, errors.New("snmp walk response error " + pkt.Error.String())
		}
		if len(pkt.Variables) == 0 {
			result.Complete = true
			return result, nil
		}
		for _, v := range pkt.Variables {
			name := "." + strings.TrimPrefix(v.Name, ".")
			if v.Type == gosnmp.EndOfMibView || v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance ||
				!strings.HasPrefix(name, root+".") {
				result.Complete = true
				return result, nil
			}
			if compareOIDs(cursor, name) >= 0 {
				return result, errWalkNotIncreasing
			}
			cursor = name
			result.Cursor = strings.TrimPrefix(name, ".")
			if _, skipped := underSkip(name, skips); skipped {
				continue
			}
			if value, ok := typedValue(v); ok {
				result.Values = append(result.Values, value)
				result.Last = value.OID
			}
			if req.Limit > 0 && len(result.Values) >= req.Limit {
				break
			}
		}
	}
}

func underSkip(name string, skips []string) (string, bool) {
	for _, skip := range skips {
		if name == skip || strings.HasPrefix(name, skip+".") {
			return skip, true
		}
	}
	return "", false
}

func pastSkipped(cursor string, skips []string) (string, bool) {
	for range len(skips) + 1 {
		skip, skipped := underSkip(cursor, skips)
		if !skipped {
			return cursor, true
		}
		next, ok := siblingAfter(skip)
		if !ok {
			return "", false
		}
		cursor = next
	}
	return cursor, true
}

func siblingAfter(oid string) (string, bool) {
	arcs := strings.Split(strings.TrimPrefix(oid, "."), ".")
	for len(arcs) > 0 {
		last, err := strconv.ParseUint(arcs[len(arcs)-1], 10, 32)
		if err == nil && last < math.MaxUint32 {
			arcs[len(arcs)-1] = strconv.FormatUint(last+1, 10)
			return "." + strings.Join(arcs, "."), true
		}
		arcs = arcs[:len(arcs)-1]
	}
	return "", false
}

// ADR-0648
func typedValue(v gosnmp.SnmpPDU) (Value, bool) {
	out := Value{OID: strings.TrimPrefix(v.Name, ".")}
	switch v.Type {
	case gosnmp.Integer:
		out.Type = TypeInteger
	case gosnmp.Counter32:
		out.Type = TypeCounter32
	case gosnmp.Gauge32:
		out.Type = TypeGauge32
	case gosnmp.Uinteger32:
		out.Type = TypeUnsigned32
	case gosnmp.TimeTicks:
		out.Type = TypeTimeTicks
	case gosnmp.Counter64:
		out.Type = TypeCounter64
	case gosnmp.OctetString:
		out.Type = TypeOctetString
	case gosnmp.ObjectIdentifier:
		out.Type = TypeOID
	case gosnmp.IPAddress:
		out.Type = TypeIPAddress
	case gosnmp.Opaque, gosnmp.OpaqueFloat, gosnmp.OpaqueDouble:
		out.Type = TypeOpaque
	case gosnmp.BitString:
		out.Type = TypeBits
	case gosnmp.NsapAddress:
		out.Type = TypeNsap
	default:
		return Value{}, false
	}
	if out.Numeric() {
		number := gosnmp.ToBigInt(v.Value)
		if number == nil {
			return Value{}, false
		}
		if !number.IsInt64() {
			out.Overflow = number.Sign() > 0
			return out, out.Overflow
		}
		out.Int = number.Int64()
		return out, true
	}
	switch value := v.Value.(type) {
	case []byte:
		out.Bytes = bytes.Clone(value[:min(len(value), maxWalkValueBytes)])
	case string:
		out.Bytes = []byte(strings.TrimPrefix(value, "."))
	}
	return out, true
}

// ADR-0648
func ValueFromPDU(p PDU) Value {
	switch {
	case p.IsOID:
		return Value{OID: strings.TrimPrefix(p.OID, "."), Type: TypeOID, Bytes: []byte(strings.TrimPrefix(string(p.Bytes), "."))}
	case p.IsInt && p.Int >= math.MinInt32 && p.Int <= math.MaxInt32:
		return Value{OID: strings.TrimPrefix(p.OID, "."), Type: TypeInteger, Int: p.Int}
	case p.IsInt:
		return Value{OID: strings.TrimPrefix(p.OID, "."), Type: TypeCounter64, Int: p.Int}
	default:
		return Value{OID: strings.TrimPrefix(p.OID, "."), Type: TypeOctetString, Bytes: bytes.Clone(p.Bytes)}
	}
}

// ADR-0648
func WalkUntyped(sess Session, req WalkRequest) (WalkResult, error) {
	pdus, err := sess.Walk(strings.TrimPrefix(req.Root, "."))
	if err != nil && !errors.Is(err, ErrWalkLimit) {
		return WalkResult{}, err
	}
	values := make([]Value, 0, len(pdus))
	for _, pdu := range pdus {
		values = append(values, ValueFromPDU(pdu))
	}
	result := WalkValues(values, req)
	if errors.Is(err, ErrWalkLimit) && result.Complete {
		result.Complete, result.Cut = false, true
	}
	return result, nil
}

// ADR-0648
func WalkValues(values []Value, req WalkRequest) WalkResult {
	sorted := slices.Clone(values)
	slices.SortFunc(sorted, func(a, b Value) int { return compareOIDs(a.OID, b.OID) })
	root := "." + strings.TrimPrefix(req.Root, ".")
	after := strings.TrimPrefix(req.After, ".")
	skips := dotPrefixed(req.Skip)
	var result WalkResult
	for _, value := range sorted {
		name := "." + strings.TrimPrefix(value.OID, ".")
		if !strings.HasPrefix(name, root+".") || (after != "" && compareOIDs(after, value.OID) >= 0) {
			continue
		}
		if req.Limit > 0 && len(result.Values) >= req.Limit {
			result.Cut = true
			return result
		}
		result.Cursor = strings.TrimPrefix(value.OID, ".")
		if _, skipped := underSkip(name, skips); skipped {
			continue
		}
		result.Values = append(result.Values, value)
		result.Last = result.Cursor
	}
	result.Complete = true
	return result
}

// ADR-0648
func GetUntyped(sess Session, oids []string) ([]Value, error) {
	pdus, err := sess.Get(oids)
	values := make([]Value, 0, len(pdus))
	for _, pdu := range pdus {
		values = append(values, ValueFromPDU(pdu))
	}
	return values, err
}

func dotPrefixed(oids []string) []string {
	out := make([]string, len(oids))
	for i, oid := range oids {
		out[i] = "." + strings.TrimPrefix(oid, ".")
	}
	return out
}
