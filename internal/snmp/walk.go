package snmp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// ADR-0117
var errWalkNotIncreasing = errors.New("walk returned a non-increasing OID")

// ADR-0117
var errWalkRepeated = errors.New("walk returned a repeated OID")

// ADR-0117
const maxWalkBytes = 2 << 20

// ADR-0117
const maxWalkValueBytes = 4 << 10

// ADR-0090 ADR-0117
func detachPDU(v gosnmp.SnmpPDU) (gosnmp.SnmpPDU, int) {
	size := len(v.Name)
	switch value := v.Value.(type) {
	case []byte:
		if len(value) > maxWalkValueBytes {
			value = value[:maxWalkValueBytes]
		}
		v.Value = bytes.Clone(value)
		size += len(value)
	case string:
		size += len(value)
	}
	return v, size
}

type walkTransport struct {
	getBulk func(oid string, maxRepetitions uint32) (*gosnmp.SnmpPacket, error)
	getNext func(oid string) (*gosnmp.SnmpPacket, error)
	get     func(oid string) (*gosnmp.SnmpPacket, error)
}

func pacedTransport(ctx context.Context, inner walkTransport, pause time.Duration) walkTransport {
	wait := func() error {
		if ctx == nil {
			ctx = context.Background()
		}
		timer := time.NewTimer(pause)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	return walkTransport{
		getBulk: func(oid string, maxRepetitions uint32) (*gosnmp.SnmpPacket, error) {
			if err := wait(); err != nil {
				return nil, err
			}
			return inner.getBulk(oid, maxRepetitions)
		},
		getNext: func(oid string) (*gosnmp.SnmpPacket, error) {
			if err := wait(); err != nil {
				return nil, err
			}
			return inner.getNext(oid)
		},
		get: func(oid string) (*gosnmp.SnmpPacket, error) {
			if err := wait(); err != nil {
				return nil, err
			}
			return inner.get(oid)
		},
	}
}

// ADR-0117
func walkSubtree(transport walkTransport, root string, bulk bool, maxRepetitions uint32) ([]gosnmp.SnmpPDU, error) {
	root = "." + strings.TrimPrefix(root, ".")
	var lastErr error
	modes := []bool{false}
	if bulk {
		modes = []bool{true, false}
	}
	for _, useBulk := range modes {
		out, err := walkAttempt(transport, root, useBulk, maxRepetitions, false)
		if errors.Is(err, errWalkNotIncreasing) {
			out, err = walkAttempt(transport, root, useBulk, maxRepetitions, true)
		}
		if err == nil || errors.Is(err, ErrWalkLimit) {
			return out, err
		}
		if errors.Is(err, ErrNoResponse) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

// ADR-0117
func walkAttempt(
	transport walkTransport, root string, useBulk bool, maxRepetitions uint32, tolerateOrder bool,
) ([]gosnmp.SnmpPDU, error) {
	if maxRepetitions == 0 {
		maxRepetitions = 1
	}
	var out []gosnmp.SnmpPDU
	retained := 0
	seen := map[string]struct{}{}
	cursor := root
	for requests := 1; ; requests++ {
		var pkt *gosnmp.SnmpPacket
		var err error
		if useBulk {
			pkt, err = transport.getBulk(cursor, maxRepetitions)
		} else {
			pkt, err = transport.getNext(cursor)
		}
		if err != nil {
			return nil, err
		}
		if pkt == nil {
			return nil, errors.New("snmp walk returned no response packet")
		}
		switch {
		case pkt.Error == gosnmp.TooBig && useBulk && maxRepetitions > 1:
			maxRepetitions /= 2
			continue
		case pkt.Error == gosnmp.NoSuchName && !useBulk:
			return out, nil
		case pkt.Error != gosnmp.NoError:
			return nil, fmt.Errorf("snmp walk response error %v at index %d", pkt.Error, pkt.ErrorIndex)
		}
		if len(pkt.Variables) == 0 {
			return out, nil
		}
		for i, v := range pkt.Variables {
			if v.Type == gosnmp.EndOfMibView || v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance {
				return out, nil
			}
			name := "." + strings.TrimPrefix(v.Name, ".")
			if !strings.HasPrefix(name, root+".") {
				if requests == 1 && i == 0 {
					return leafInstance(transport, root)
				}
				return out, nil
			}
			if _, repeated := seen[name]; repeated {
				if tolerateOrder {
					return nil, errWalkRepeated
				}
				return nil, errWalkNotIncreasing
			}
			if !tolerateOrder && compareOIDs(cursor, name) >= 0 {
				return nil, errWalkNotIncreasing
			}
			detached, size := detachPDU(v)
			if retained+size > maxWalkBytes {
				return out, ErrWalkLimit
			}
			retained += size
			seen[name] = struct{}{}
			out = append(out, detached)
			if len(out) >= maxWalkRows {
				return out, ErrWalkLimit
			}
			cursor = name
		}
	}
}

func leafInstance(transport walkTransport, root string) ([]gosnmp.SnmpPDU, error) {
	pkt, err := transport.get(root)
	if err != nil {
		return nil, err
	}
	if pkt == nil || pkt.Error != gosnmp.NoError {
		return nil, nil
	}
	for _, v := range pkt.Variables {
		if "."+strings.TrimPrefix(v.Name, ".") == root &&
			v.Type != gosnmp.NoSuchObject && v.Type != gosnmp.NoSuchInstance && v.Type != gosnmp.EndOfMibView {
			detached, _ := detachPDU(v)
			return []gosnmp.SnmpPDU{detached}, nil
		}
	}
	return nil, nil
}

func compareOIDs(a, b string) int {
	as := strings.Split(strings.TrimPrefix(a, "."), ".")
	bs := strings.Split(strings.TrimPrefix(b, "."), ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, xerr := strconv.ParseUint(as[i], 10, 64)
		y, yerr := strconv.ParseUint(bs[i], 10, 64)
		if xerr != nil || yerr != nil {
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
			continue
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	default:
		return 0
	}
}
