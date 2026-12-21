package evidence

import (
	"errors"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type fakePrinter struct {
	values    []snmp.Value
	silentAt  string
	requests  []string
	walkLimit []int
}

func (f *fakePrinter) Get(oids []string) ([]snmp.PDU, error) { return nil, errors.New("untyped get") }

func (f *fakePrinter) Walk(string) ([]snmp.PDU, error) { return nil, errors.New("untyped walk") }

func (f *fakePrinter) Close() error { return nil }

func (f *fakePrinter) WalkTyped(req snmp.WalkRequest) (snmp.WalkResult, error) {
	f.requests = append(f.requests, "walk "+req.Root)
	f.walkLimit = append(f.walkLimit, req.Limit)
	if f.silentAt != "" {
		var before []snmp.Value
		for _, v := range f.values {
			if compareOIDs(v.OID, f.silentAt) < 0 {
				before = append(before, v)
			}
		}
		result := snmp.WalkValues(before, req)
		if under(f.silentAt, req.Root) || compareOIDs(req.Root, f.silentAt) > 0 {
			result.Complete = false
			return result, snmp.ErrStoppedAnswering
		}
		return result, nil
	}
	return snmp.WalkValues(f.values, req), nil
}

func (f *fakePrinter) GetTyped(oids []string) ([]snmp.Value, error) {
	f.requests = append(f.requests, "get "+strings.Join(oids, ","))
	var out []snmp.Value
	for _, oid := range oids {
		for _, v := range f.values {
			if v.OID == oid {
				out = append(out, v)
			}
		}
	}
	return out, nil
}

func under(oid, root string) bool { return strings.HasPrefix(oid, root+".") }

func guarded(f *fakePrinter, sysObjectID string, enterprise bool) *boundary.EvidenceReader {
	return boundary.NewGuard(f, boundary.Options{
		Mode: boundary.Audit, Seed: boundary.Identity{SysObjectID: boundary.MustOID(sysObjectID), Printer: true},
		EnterpriseSubtree: enterprise,
	}).Evidence(false)
}

type unguarded struct {
	*fakePrinter
	identity boundary.Identity
}

func (u unguarded) Walk(req snmp.WalkRequest) (snmp.WalkResult, error) { return u.WalkTyped(req) }

func (u unguarded) Get(oids []string) ([]snmp.Value, error) { return u.GetTyped(oids) }

func (u unguarded) Identity() boundary.Identity { return u.identity }

func (u unguarded) EnterpriseRoots() []boundary.EnterpriseRoot {
	return boundary.V1.Enterprise(u.identity, true)
}

func integer(oid string, t snmp.ValueType, n int64) snmp.Value {
	return snmp.Value{OID: oid, Type: t, Int: n}
}

func text(oid, s string) snmp.Value {
	return snmp.Value{OID: oid, Type: snmp.TypeOctetString, Bytes: []byte(s)}
}

func objectID(oid, value string) snmp.Value {
	return snmp.Value{OID: oid, Type: snmp.TypeOID, Bytes: []byte(value)}
}
