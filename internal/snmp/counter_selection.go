package snmp

import (
	"strconv"
	"strings"
)

// ADR-0111
const counterSelectionRevision = 2

// ADR-0111
var packRevisions = map[string]int{
	"builtin:ricoh":          3,
	"builtin:xerox":          counterSelectionRevision,
	"builtin:lexmark":        counterSelectionRevision,
	"builtin:sharp":          counterSelectionRevision,
	"builtin:canon":          1,
	"builtin:konica-minolta": 1,
	"builtin:brother":        1,
}

func CounterSelectionRevision(manufacturer, strategy string) int {
	return packRevisions[resolveCounterStrategy(manufacturer, strategy)]
}

// ADR-0111
type meter struct {
	value     *int64
	seen      bool
	ambiguous bool
}

func (m *meter) add(value *int64) {
	switch {
	case m.ambiguous:
	case !m.seen:
		m.value, m.seen = value, true
	case !equalCount(m.value, value):
		m.value, m.ambiguous = nil, true
	}
}

func equalCount(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (m meter) or(fallback meter) meter {
	if m.ambiguous || m.value != nil {
		return m
	}
	return fallback
}

func sumMeters(parts ...meter) meter {
	var sum *int64
	for _, part := range parts {
		if part.ambiguous {
			return part
		}
		sum = sumPtrN(sum, part.value)
	}
	return meter{value: sum, seen: sum != nil}
}

type labelRank int

const (
	labelContains labelRank = iota
	labelExactResettable
	labelExact
	labelRanks
)

// ADR-0111
type labeledMeter struct {
	labeled  [labelRanks]bool
	readable [labelRanks]meter
}

func (l *labeledMeter) add(rank labelRank, value *int64) {
	l.labeled[rank] = true
	if value != nil {
		l.readable[rank].add(value)
	}
}

func (l *labeledMeter) selected() meter {
	named := false
	for rank := labelRanks - 1; rank >= labelContains; rank-- {
		if l.readable[rank].seen {
			if named {
				return meter{ambiguous: true}
			}
			return l.readable[rank]
		}
		named = named || l.labeled[rank]
	}
	return meter{}
}

// ADR-0111
func (v *VendorCounters) setSplit(mono, color meter) {
	if mono.ambiguous || color.ambiguous {
		v.SplitWithheld = true
		v.ColorWithheld = color.ambiguous || nonNegativeCounter(color.value) != nil
		return
	}
	v.Mono, v.Color = mono.value, color.value
}

func (v *VendorCounters) setTotal(total meter) {
	v.Total, v.TotalWithheld = total.value, total.ambiguous
}

// ADR-0111
func xeroxImpressionRank(suffix, label string, names ...string) labelRank {
	name := normalizedLabel(label)
	if code, rest, ok := strings.Cut(name, " - "); ok && isXeroxCounterCode(code) {
		name = rest
	}
	for _, exact := range names {
		if name != exact {
			continue
		}
		if xeroxRowType(suffix) == xeroxResettableRowType {
			return labelExactResettable
		}
		return labelExact
	}
	return labelContains
}

func isXeroxCounterCode(code string) bool {
	digits, ok := strings.CutPrefix(code, "c")
	if !ok {
		return false
	}
	_, err := strconv.ParseUint(digits, 10, 16)
	return err == nil
}

func normalizedLabel(label string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.Trim(label, "\x00"))), " ")
}
