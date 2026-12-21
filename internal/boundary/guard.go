package boundary

import (
	"errors"
	"strings"
	"sync"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type Mode uint8

const (
	Audit Mode = iota
	Enforce
)

func (m Mode) String() string {
	if m == Enforce {
		return "enforce"
	}
	return "audit"
}

var ErrOutsideBoundary = errors.New("outside the collection boundary")

type Event struct {
	Mode    Mode
	Op      string
	OID     string
	Port    string
	Verdict Verdict
}

const maxReported = 64

var (
	reportMu sync.Mutex
	reporter func(Event)
	reported = map[string]struct{}{}
)

func SetReporter(f func(Event)) {
	reportMu.Lock()
	defer reportMu.Unlock()
	reporter = f
	reported = map[string]struct{}{}
}

func emit(e Event, observe func(Event)) {
	if observe != nil {
		observe(e)
		return
	}
	key := e.Mode.String() + "/" + e.Op + "/" + e.Verdict.String() + "/" + e.Port + "/" + reportKey(e.OID)
	reportMu.Lock()
	f := reporter
	_, seen := reported[key]
	if !seen && len(reported) < maxReported {
		reported[key] = struct{}{}
	}
	reportMu.Unlock()
	if f != nil && !seen {
		f(e)
	}
}

func reportKey(oid string) string {
	parts := strings.SplitN(oid, ".", 11)
	if len(parts) > 10 {
		parts = parts[:10]
	}
	return strings.Join(parts, ".")
}

type Options struct {
	Mode              Mode
	Seed              Identity
	EnterpriseSubtree bool
	Observe           func(Event)
}

// ADR-0736
type Counts struct {
	Requests  uint64
	Denied    uint64
	Unproven  uint64
	Outside   uint64
	Malformed uint64
	Unlisted  uint64
	Dropped   uint64
}

func (c *Counts) add(v Verdict) {
	switch v {
	case Denied:
		c.Denied++
	case Unproven:
		c.Unproven++
	case Outside:
		c.Outside++
	case Malformed:
		c.Malformed++
	case Unlisted:
		c.Unlisted++
	}
}

// ADR-0645
type Guard struct {
	inner      snmp.Session
	policy     Policy
	mode       Mode
	enterprise bool
	observe    func(Event)

	mu     sync.Mutex
	learn  *learner
	counts Counts
}

func NewGuard(inner snmp.Session, opts Options) *Guard {
	return &Guard{
		inner: inner, policy: V1, mode: opts.Mode, enterprise: opts.EnterpriseSubtree,
		observe: opts.Observe, learn: newLearner(V1, opts.Seed),
	}
}

func (g *Guard) Counts() Counts {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.counts
}

func (g *Guard) Identity() Identity {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.learn.current()
}

func (g *Guard) EnterpriseRoots() []EnterpriseRoot {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ownEnterprise()
}

func (g *Guard) ownEnterprise() []EnterpriseRoot {
	return g.policy.Enterprise(g.learn.current(), g.enterprise)
}

func (g *Guard) Get(oids []string) ([]snmp.PDU, error) {
	admitted := make([]string, 0, len(oids))
	for _, oid := range oids {
		if g.admit("get", oid, true) {
			admitted = append(admitted, oid)
		}
	}
	if len(admitted) == 0 {
		return nil, ErrOutsideBoundary
	}
	pdus, err := g.inner.Get(admitted)
	return g.receive(pdus, nil), err
}

func (g *Guard) Walk(root string) ([]snmp.PDU, error) {
	if !g.admit("walk", root, false) {
		return nil, ErrOutsideBoundary
	}
	pdus, err := g.inner.Walk(root)
	parsed, _ := ParseOID(root)
	return g.receive(pdus, parsed), err
}

func (g *Guard) Close() error { return g.inner.Close() }

func (g *Guard) Allows(root string) bool {
	return g.mode == Audit || g.allowsRoot(root, g.ownEnterprise)
}

func (g *Guard) allowsRoot(root string, own func() []EnterpriseRoot) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.judge(root, own(), false) == Allowed
}

func (g *Guard) admit(op, text string, exact bool) bool {
	verdict := g.judgeRequest(text, exact, g.ownEnterprise)
	if verdict == Allowed {
		return true
	}
	emit(Event{Mode: g.mode, Op: op, OID: strings.TrimPrefix(text, "."), Verdict: verdict}, g.observe)
	return g.mode == Audit
}

func (g *Guard) judgeRequest(text string, exact bool, own func() []EnterpriseRoot) Verdict {
	g.mu.Lock()
	defer g.mu.Unlock()
	verdict := g.judge(text, own(), exact)
	g.counts.Requests++
	g.counts.add(verdict)
	return verdict
}

func (g *Guard) judge(text string, own []EnterpriseRoot, exact bool) Verdict {
	oid, err := ParseOID(text)
	if err != nil {
		return Malformed
	}
	if !exact {
		for _, get := range g.policy.ExactGets {
			if oid.Equal(get) {
				return Denied
			}
		}
	}
	return g.policy.Judge(oid, own)
}

func (g *Guard) receive(pdus []snmp.PDU, root OID) []snmp.PDU {
	return filterAnswers(g, pdus, root, g.mode == Audit, g.ownEnterprise, func(pdu snmp.PDU) (string, bool, []byte) {
		return pdu.OID, pdu.IsOID, pdu.Bytes
	})
}

func filterAnswers[T any](g *Guard, answers []T, root OID, audit bool, ownFn func() []EnterpriseRoot, read func(T) (oid string, isOID bool, value []byte)) []T {
	if len(answers) == 0 {
		return answers
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	parsed := make([]OID, len(answers))
	for i, answer := range answers {
		text, isOID, value := read(answer)
		if oid, err := ParseOID(text); err == nil {
			parsed[i] = oid
			g.learn.observe(oid, isOID, string(value))
		}
	}
	own := ownFn()
	kept := answers
	if !audit {
		kept = make([]T, 0, len(answers))
	}
	for i, answer := range answers {
		if parsed[i] == nil || g.policy.Judge(parsed[i], own) != Allowed || (root != nil && !parsed[i].Under(root)) {
			g.counts.Dropped++
		} else if !audit {
			kept = append(kept, answer)
		}
	}
	return kept
}
