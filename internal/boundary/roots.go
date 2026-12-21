package boundary

import (
	"slices"
	"strings"
)

type Verdict uint8

const (
	Allowed Verdict = iota
	Denied
	Unproven
	Outside
	Malformed
	Unlisted
)

var verdictNames = [...]string{"allowed", "denied", "unproven_enterprise", "outside", "malformed", "unlisted_manufacturer_branch"}

func (v Verdict) String() string { return verdictNames[v] }

const (
	SourceSys   = "pen_sys"
	SourceHR    = "pen_hr"
	SourceAlias = "alias"
)

type EnterpriseRoot struct {
	PEN    uint32
	Source string
}

type Identity struct {
	SysObjectID OID
	HrDeviceIDs []OID
	Printer     bool
}

var (
	oidSysObjectID  = MustOID("1.3.6.1.2.1.1.2.0")
	oidHrDeviceType = MustOID("1.3.6.1.2.1.25.3.2.1.2")
	oidHrDeviceID   = MustOID("1.3.6.1.2.1.25.3.2.1.4")
)

// ADR-0645
func (p Policy) Enterprise(id Identity, enabled bool) []EnterpriseRoot {
	if !enabled || !id.Printer {
		return nil
	}
	var roots []EnterpriseRoot
	add := func(pen uint32, source string) {
		if slices.Contains(p.GenericPENs, pen) || len(roots) >= p.MaxEnterpriseRoots {
			return
		}
		for _, root := range roots {
			if root.PEN == pen {
				return
			}
		}
		roots = append(roots, EnterpriseRoot{PEN: pen, Source: source})
	}
	if pen, ok := p.penOf(id.SysObjectID); ok {
		add(pen, SourceSys)
	}
	for _, hr := range id.HrDeviceIDs {
		if pen, ok := p.penOf(hr); ok {
			add(pen, SourceHR)
		}
	}
	for _, root := range slices.Clone(roots) {
		for _, alias := range p.EngineAliases {
			if alias.PEN == root.PEN {
				add(alias.Engine, SourceAlias)
			}
		}
	}
	return roots
}

func (p Policy) penOf(oid OID) (uint32, bool) {
	if len(oid) <= len(p.EnterpriseRoot) || !oid.Under(p.EnterpriseRoot) {
		return 0, false
	}
	pen := oid[len(p.EnterpriseRoot)]
	return pen, pen != 0
}

// ADR-0645 ADR-0736
func (p Policy) Judge(oid OID, own []EnterpriseRoot) Verdict {
	for _, exact := range p.ExactGets {
		if oid.Equal(exact) {
			return Allowed
		}
	}
	if _, denied := underAny(oid, p.DenyRoots); denied {
		return Denied
	}
	if _, standard := underAny(oid, p.StandardRoots); standard {
		return Allowed
	}
	if pen, ok := p.penOf(oid); ok {
		if !slices.ContainsFunc(own, func(root EnterpriseRoot) bool { return root.PEN == pen }) {
			return Unproven
		}
		if _, listed := underAny(oid, p.Branches(oid)); listed {
			return Allowed
		}
		return Unlisted
	}
	return Outside
}

// ADR-0736
func (p Policy) Branches(oid OID) []OID {
	pen, ok := p.penOf(oid)
	if !ok {
		return nil
	}
	for _, m := range p.ManufacturerBranches {
		if m.PEN == pen {
			return m.Branches
		}
	}
	return nil
}

func (p Policy) Denied(text string) bool {
	oid, err := ParseOID(text)
	return err == nil && p.Judge(oid, nil) == Denied
}

type learner struct {
	printerMIB  OID
	hrPrinter   OID
	identity    Identity
	answered    bool
	printerRows map[string]bool
	hrByRow     map[string]OID
}

func newLearner(p Policy, seed Identity) *learner {
	return &learner{printerMIB: p.PrinterMIB, hrPrinter: p.HrDevicePrinter, identity: seed, printerRows: map[string]bool{}, hrByRow: map[string]OID{}}
}

// ADR-0736
func (l *learner) observe(oid OID, isOID bool, value string) {
	if isOID && oid.Equal(oidSysObjectID) {
		if parsed, err := ParseOID(strings.TrimSpace(value)); err == nil {
			l.identity.SysObjectID = parsed
		}
	}
	if isOID && oid.Under(oidHrDeviceType) && len(oid) > len(oidHrDeviceType) {
		row := oid[len(oidHrDeviceType):].String()
		if parsed, err := ParseOID(strings.TrimSpace(value)); err == nil && parsed.Equal(l.hrPrinter) {
			l.printerRows[row] = true
			l.identity.Printer = true
		}
	}
	if isOID && oid.Under(oidHrDeviceID) && len(oid) > len(oidHrDeviceID) {
		if parsed, err := ParseOID(strings.TrimSpace(value)); err == nil {
			l.hrByRow[oid[len(oidHrDeviceID):].String()] = parsed
		}
	}
	if oid.Under(l.printerMIB) {
		l.identity.Printer, l.answered = true, true
	}
}

func (l *learner) current() Identity {
	id := l.identity
	rows := make([]string, 0, len(l.hrByRow))
	for row := range l.hrByRow {
		if l.printerRows[row] {
			rows = append(rows, row)
		}
	}
	slices.Sort(rows)
	for _, row := range rows {
		id.HrDeviceIDs = append(id.HrDeviceIDs, l.hrByRow[row])
	}
	return id
}
