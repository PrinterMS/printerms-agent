package evidence

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const (
	probeLimit       = 64
	oidSysObjectID   = "1.3.6.1.2.1.1.2.0"
	oidHrDeviceType  = "1.3.6.1.2.1.25.3.2.1.2"
	oidHrDeviceID    = "1.3.6.1.2.1.25.3.2.1.4"
	oidPrtMarkerLife = "1.3.6.1.2.1.43.10.2.1.4"
)

var (
	enterpriseRoot      = boundary.MustOID("1.3.6.1.4.1")
	errNothingCollected = errors.New("evidence pass collected nothing")
)

type SNMPReader interface {
	Walk(snmp.WalkRequest) (snmp.WalkResult, error)
	Get([]string) ([]snmp.Value, error)
	Identity() boundary.Identity
	EnterpriseRoots() []boundary.EnterpriseRoot
}

type IPPQuery func(ctx context.Context, names []string) ([]printeripp.EvidenceAttribute, error)

type Pass struct {
	Device     Device
	Mode       string
	Cursor     string
	Effective  Effective
	SNMP       SNMPReader
	IPP        IPPQuery
	LocalRPS   int
	Fragile    bool
	Manifest   string
	CapturedAt time.Time
}

type Outcome struct {
	Reading     Reading
	Cursor      string
	Finished    bool
	Silent      bool
	IPPAnswered bool
	PrinterMIB  bool
}

type Collector struct {
	Classifier Classifier
	Labeler    boundary.Labeler
	Budgets    boundary.Budgets
	Now        func() time.Time
	Sleep      func(context.Context, time.Duration) error
}

func NewCollector(labeler boundary.Labeler) Collector {
	return Collector{Classifier: NewClassifier(labeler), Labeler: labeler, Budgets: boundary.V1.Budgets}
}

type root struct {
	oid      boundary.OID
	source   string
	unlisted bool
}

type walkPlan struct {
	limit, rps int
	deadline   time.Time
	skips      []boundary.OID
}

// ADR-0648
func (c Collector) Collect(ctx context.Context, p Pass) (Outcome, error) {
	reading := Reading{
		Device: headerDevice(p.Device), Boundary: boundary.Version, Manifest: p.Manifest, PlanID: p.Effective.PlanID,
		Mode: p.Mode, Parser: ParserVersion, Snapshot: Snapshot{CapturedAt: p.CapturedAt.UTC()},
	}
	var outcome Outcome
	if p.SNMP != nil && slices.Contains(p.Effective.Channels, boundary.ChannelSNMP) {
		reading.Channels = append(reading.Channels, boundary.ChannelSNMP)
		outcome = c.collectSNMP(ctx, p, &reading.Snapshot)
	}
	if p.IPP != nil && !outcome.Silent && slices.Contains(p.Effective.Channels, boundary.ChannelIPP) && len(p.Effective.IPP) > 0 {
		reading.Channels = append(reading.Channels, boundary.ChannelIPP)
		attributes, err := p.IPP(ctx, p.Effective.IPP)
		if err != nil {
			reading.Snapshot.IPPState = StateFailed
		} else {
			reading.Snapshot.IPP = IPPValues(attributes, c.Labeler)
			reading.Snapshot.IPPState = StateComplete
			outcome.IPPAnswered = true
		}
	}
	snap := reading.Snapshot
	if len(reading.Channels) == 0 || (len(snap.SNMP) == 0 && len(snap.Coverage) == 0 && len(snap.IPP) == 0) {
		return outcome, errNothingCollected
	}
	reading.Cursor = outcome.Cursor
	outcome.Reading = reading
	return outcome, nil
}

func (c Collector) collectSNMP(ctx context.Context, p Pass, snap *Snapshot) Outcome {
	reader := p.SNMP
	c.preamble(reader)
	before, beforeOK := c.lifeCounts(reader)
	var values []snmp.Value
	var coverage []Coverage
	var outcome Outcome
	if p.Mode == ModeSurvey {
		values, coverage, outcome = c.survey(ctx, p)
	} else {
		values, coverage, outcome.Silent = c.read(ctx, p)
	}
	if !outcome.Silent && beforeOK {
		if after, ok := c.lifeCounts(reader); ok {
			stable := slices.Equal(before, after)
			snap.Stable = &stable
		}
	}
	snap.SNMP = c.Classifier.Bindings(values)
	if len(snap.SNMP) > MaxBindings {
		snap.SNMP = snap.SNMP[:MaxBindings]
	}
	snap.Coverage = coverage
	if len(snap.Coverage) > MaxCoverage {
		snap.Coverage = snap.Coverage[:MaxCoverage]
	}
	snap.Identity = identityBlock(reader)
	outcome.PrinterMIB = reader.Identity().Printer
	return outcome
}

func (c Collector) preamble(reader SNMPReader) {
	_, _ = reader.Get([]string{oidSysObjectID})
	for _, column := range []string{oidHrDeviceType, oidHrDeviceID} {
		_, _ = reader.Walk(snmp.WalkRequest{Root: column, Limit: probeLimit})
	}
}

func (c Collector) lifeCounts(reader SNMPReader) ([]int64, bool) {
	result, err := reader.Walk(snmp.WalkRequest{Root: oidPrtMarkerLife, Limit: probeLimit})
	if err != nil || len(result.Values) == 0 || !result.Complete {
		return nil, false
	}
	counts := make([]int64, 0, len(result.Values))
	for _, v := range result.Values {
		counts = append(counts, v.Int)
	}
	return counts, true
}

// ADR-0648
func (c Collector) survey(ctx context.Context, p Pass) ([]snmp.Value, []Coverage, Outcome) {
	budget := c.Budgets.Survey
	rps := boundary.RequestsPerSecond(budget.RequestsPerSecond, p.LocalRPS)
	if p.Fragile {
		rps = max(1, rps/2)
	}
	plan := walkPlan{limit: budget.PassBindings, rps: rps, deadline: c.now().Add(time.Duration(budget.PassSeconds) * time.Second), skips: p.Effective.Skips}
	roots := standardRoots()
	cursor, started := p.Cursor, p.Cursor == ""
	var values []snmp.Value
	var coverage []Coverage
	var outcome Outcome
	stopped := false
	for i := 0; i < len(roots); i++ {
		r := roots[i]
		if i == len(boundary.V1.StandardRoots)-1 {
			roots = append(roots, enterpriseRoots(p.SNMP)...)
		}
		after := ""
		if !started {
			if cursor != r.oid.String() && !strictlyUnder(cursor, r.oid) {
				continue
			}
			started = true
			if cursor != r.oid.String() {
				after = cursor
			}
		}
		cov := Coverage{Root: r.oid.String(), Method: MethodWalk, Source: r.source}
		switch {
		case r.unlisted || stopped || ctx.Err() != nil || slices.ContainsFunc(plan.skips, r.oid.Under):
			cov.State = StateSkipped
			coverage = append(coverage, cov)
			continue
		case plan.limit-len(values) <= 0 || !c.now().Before(plan.deadline):
			cov.State, cov.Budget = StateSkipped, true
			coverage = append(coverage, cov)
			if outcome.Cursor == "" {
				outcome.Cursor = r.oid.String()
			}
			continue
		}
		result, err := p.SNMP.Walk(c.walkRequest(r.oid, after, plan, len(values)))
		if errors.Is(err, boundary.ErrOutsideBoundary) {
			continue
		}
		values = append(values, result.Values...)
		silent := silentError(err)
		cov = c.walkCoverage(cov, result, after, err)
		coverage = append(coverage, cov)
		if (silent || cov.Budget) && outcome.Cursor == "" {
			outcome.Cursor = cmp.Or(result.Cursor, after, r.oid.String())
		}
		if silent {
			outcome.Silent, stopped = true, true
		}
	}
	if !started {
		return c.survey(ctx, Pass{SNMP: p.SNMP, Effective: p.Effective, LocalRPS: p.LocalRPS, Fragile: p.Fragile})
	}
	outcome.Finished = !outcome.Silent && outcome.Cursor == ""
	return values, coverage, outcome
}

// ADR-0649
func (c Collector) read(ctx context.Context, p Pass) ([]snmp.Value, []Coverage, bool) {
	budget := c.Budgets.Read
	rps := boundary.RequestsPerSecond(budget.RequestsPerSecond, p.LocalRPS)
	plan := walkPlan{limit: budget.PassBindings, rps: rps, deadline: c.now().Add(time.Duration(budget.PassSeconds) * time.Second), skips: p.Effective.Skips}
	walks := readWalks(p.Effective)
	gets := readGets(p.Effective, walks)
	var values []snmp.Value
	for start := 0; start < len(gets); start += budget.GetBatch {
		if ctx.Err() != nil || plan.limit-len(values) <= 0 || !c.now().Before(plan.deadline) {
			break
		}
		if start > 0 {
			if err := c.sleep(ctx, time.Second/time.Duration(rps)); err != nil {
				break
			}
		}
		got, err := p.SNMP.Get(gets[start:min(start+budget.GetBatch, len(gets))])
		values = append(values, got[:min(len(got), plan.limit-len(values))]...)
		if silentError(err) {
			return values, nil, true
		}
	}
	var coverage []Coverage
	owned := enterpriseRoots(p.SNMP)
	for _, oid := range walks {
		cov := Coverage{Root: oid.String(), Method: MethodWalk, Source: sourceOf(oid, owned)}
		if cov.Source == "" {
			continue
		}
		if ctx.Err() != nil || plan.limit-len(values) <= 0 || !c.now().Before(plan.deadline) {
			cov.State, cov.Budget = StateSkipped, true
			coverage = append(coverage, cov)
			continue
		}
		result, err := p.SNMP.Walk(c.walkRequest(oid, "", plan, len(values)))
		if errors.Is(err, boundary.ErrOutsideBoundary) {
			continue
		}
		values = append(values, result.Values...)
		coverage = append(coverage, c.walkCoverage(cov, result, "", err))
		if silentError(err) {
			return values, coverage, true
		}
	}
	return values, coverage, false
}

func (c Collector) walkRequest(oid boundary.OID, after string, plan walkPlan, used int) snmp.WalkRequest {
	survey := c.Budgets.Survey
	var skips []string
	for _, skip := range plan.skips {
		if skip.Under(oid) && !skip.Equal(oid) {
			skips = append(skips, skip.String())
		}
	}
	return snmp.WalkRequest{
		Root: oid.String(), After: after, Skip: skips, Limit: plan.limit - used, Deadline: plan.deadline,
		Pause: time.Second / time.Duration(max(plan.rps, 1)), MaxRepetitions: uint32(survey.MaxRepetitions),
		Timeout: time.Duration(survey.RequestTimeoutSeconds) * time.Second, Retries: survey.Retries,
		MaxTimeouts: survey.ConsecutiveTimeouts,
	}
}

func (c Collector) walkCoverage(cov Coverage, result snmp.WalkResult, after string, err error) Coverage {
	last := cmp.Or(result.Cursor, after)
	switch {
	case err != nil && last == "":
		cov.State = StateFailed
	case err != nil:
		cov.State, cov.Last = StateTruncated, last
	case result.Cut && last == "":
		cov.State, cov.Budget = StateSkipped, true
	case result.Cut:
		cov.State, cov.Last, cov.Budget = StateTruncated, last, true
	case len(result.Values) == 0 && result.Cursor == "" && after == "":
		cov.State = StateUnsupported
	default:
		cov.State = StateComplete
	}
	return cov
}

func silentError(err error) bool {
	return errors.Is(err, snmp.ErrNoResponse) || errors.Is(err, snmp.ErrStoppedAnswering)
}

func standardRoots() []root {
	out := make([]root, 0, len(boundary.V1.StandardRoots))
	for _, oid := range boundary.V1.StandardRoots {
		out = append(out, root{oid: oid, source: SourceStandard})
	}
	return out
}

// ADR-0736
func enterpriseRoots(reader SNMPReader) []root {
	owned := reader.EnterpriseRoots()
	slices.SortFunc(owned, func(a, b boundary.EnterpriseRoot) int { return cmp.Compare(a.PEN, b.PEN) })
	var out []root
	for _, r := range owned {
		tree := enterpriseRoot.Append(r.PEN)
		branches := boundary.V1.Branches(tree)
		if len(branches) == 0 {
			out = append(out, root{oid: tree, source: r.Source, unlisted: true})
		}
		for _, branch := range branches {
			out = append(out, root{oid: branch, source: r.Source})
		}
	}
	return out
}

func sourceOf(oid boundary.OID, owned []root) string {
	if slices.ContainsFunc(boundary.V1.StandardRoots, oid.Under) {
		return SourceStandard
	}
	for _, r := range owned {
		if !r.unlisted && oid.Under(r.oid) {
			return r.source
		}
	}
	return ""
}

// ADR-0736
func readWalks(e Effective) []boundary.OID {
	all := slices.Clone(e.Walks)
	slices.SortFunc(all, func(a, b boundary.OID) int { return compareOIDs(a.String(), b.String()) })
	var out []boundary.OID
	for _, oid := range all {
		if slices.ContainsFunc(e.Skips, oid.Under) || slices.ContainsFunc(out, oid.Under) {
			continue
		}
		out = append(out, oid)
	}
	return out
}

func readGets(e Effective, walks []boundary.OID) []string {
	var out []string
	for _, text := range e.Gets {
		oid, err := boundary.ParseOID(text)
		if err != nil || slices.ContainsFunc(walks, oid.Under) || slices.ContainsFunc(e.Skips, oid.Under) || slices.Contains(out, oid.String()) {
			continue
		}
		out = append(out, oid.String())
	}
	return out
}

func strictlyUnder(text string, r boundary.OID) bool {
	oid, err := boundary.ParseOID(text)
	return err == nil && oid.Under(r) && !oid.Equal(r)
}

// ADR-0648
func identityBlock(reader SNMPReader) *Identity {
	id := reader.Identity()
	out := &Identity{PENHR: []int64{}, Aliases: []int64{}}
	if id.SysObjectID != nil {
		out.SysObjectID = id.SysObjectID.String()
		if pen, ok := penOf(id.SysObjectID); ok {
			out.PENSys = pen
		}
	}
	for _, hr := range id.HrDeviceIDs {
		if pen, ok := penOf(hr); ok && !slices.Contains(out.PENHR, pen) && len(out.PENHR) < MaxPENs {
			out.PENHR = append(out.PENHR, pen)
		}
	}
	for _, r := range reader.EnterpriseRoots() {
		if r.Source == boundary.SourceAlias && len(out.Aliases) < MaxPENs {
			out.Aliases = append(out.Aliases, int64(r.PEN))
		}
	}
	return out
}

func penOf(oid boundary.OID) (int64, bool) {
	if len(oid) <= len(enterpriseRoot) || !oid.Under(enterpriseRoot) {
		return 0, false
	}
	pen := oid[len(enterpriseRoot)]
	return int64(pen), pen != 0 && !slices.Contains(boundary.V1.GenericPENs, pen)
}

func (c Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c Collector) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ADR-0648
func Batch(header proto.TelemetryBatch, readings []Reading) (proto.TelemetryBatch, error) {
	header.Kind = proto.KindEvidence
	header.Evidence = make([]json.RawMessage, 0, len(readings))
	for _, reading := range readings {
		raw, err := json.Marshal(reading)
		if err != nil {
			return proto.TelemetryBatch{}, err
		}
		header.Evidence = append(header.Evidence, raw)
	}
	return header, header.Validate()
}
