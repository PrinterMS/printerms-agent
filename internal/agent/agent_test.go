package agent

import (
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func i64(v int64) *int64 { return &v }

func TestDetectReset(t *testing.T) {
	cases := []struct {
		name                  string
		last, current         *int64
		lastUnit, currentUnit string
		want                  bool
	}{
		{"counter increased", i64(100), i64(150), "impressions", "impressions", false},
		{"counter unchanged", i64(100), i64(100), "impressions", "impressions", false},
		{"counter decreased (reset)", i64(100), i64(40), "impressions", "impressions", true},
		{"unit changed", i64(100), i64(40), "impressions", "sheets", false},
		{"legacy unit unknown", i64(100), i64(40), "", "impressions", false},
		{"no prior reading", nil, i64(40), "impressions", "impressions", false},
		{"no current reading", i64(100), nil, "impressions", "impressions", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := detectReset(tc.last, tc.lastUnit, tc.current, tc.currentUnit); got != tc.want {
				t.Fatalf("detectReset(%v,%v) = %v, want %v", deref(tc.last), deref(tc.current), got, tc.want)
			}
		})
	}
}

func TestExtendCounter32AcrossRolloverAndSubsequentSamples(t *testing.T) {
	last := int64(4294967290)
	current := int64(5)
	extended := extendCounter32(&last, proto.CounterUnitImpressions, 32, &current, proto.CounterUnitImpressions, 32)
	if extended == nil || *extended != 4294967301 {
		t.Fatalf("first rollover = %v, want 4294967301", deref(extended))
	}
	next := int64(25)
	extended = extendCounter32(extended, proto.CounterUnitImpressions, 32, &next, proto.CounterUnitImpressions, 32)
	if extended == nil || *extended != 4294967321 {
		t.Fatalf("post-rollover sample = %v, want 4294967321", deref(extended))
	}
}

func TestExtendCounter32LeavesResetAndUnprovenSourcesUnchanged(t *testing.T) {
	tests := []struct {
		name                          string
		last, current                 int64
		lastUnit, currentUnit         string
		lastWrapBits, currentWrapBits uint8
	}{
		{name: "ordinary decrease is reset", last: 100000, current: 5, lastUnit: proto.CounterUnitImpressions, currentUnit: proto.CounterUnitImpressions, lastWrapBits: 32, currentWrapBits: 32},
		{name: "vendor width unproven", last: 4294967290, current: 5, lastUnit: proto.CounterUnitImpressions, currentUnit: proto.CounterUnitImpressions},
		{name: "unit changed", last: 4294967290, current: 5, lastUnit: proto.CounterUnitSheets, currentUnit: proto.CounterUnitImpressions, lastWrapBits: 32, currentWrapBits: 32},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := extendCounter32(&test.last, test.lastUnit, test.lastWrapBits, &test.current, test.currentUnit, test.currentWrapBits)
			if got == nil || *got != test.current {
				t.Fatalf("extendCounter32() = %v, want raw %d", deref(got), test.current)
			}
		})
	}
}

func deref(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}
