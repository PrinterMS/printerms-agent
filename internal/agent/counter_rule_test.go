package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestCounterRuleChangesOnlyWithTheCounterInterpretation(t *testing.T) {
	builtin := collectorPlan{counterStrategy: "builtin:auto"}
	if got := builtin.counterRule(); got != "builtin:builtin:auto:mono=false" {
		t.Fatalf("builtin rule = %q", got)
	}
	mono := builtin
	mono.mapTotalToMono = true
	if mono.counterRule() == builtin.counterRule() {
		t.Fatal("a certified mono total is a different interpretation")
	}

	scalar := &modeldefs.ScalarCounterDefinition{Metrics: []modeldefs.ScalarCounterMetric{
		{Metric: "total", Aggregation: "first", ValueType: "integer", OIDs: []string{"1.3.6.1.4.1.55555.2.0"}},
	}}
	rule := collectorPlan{ruleID: "acme-5000-v1", counterStrategy: "remote:scalar-counters-v1", scalarCounter: scalar,
		definitionVersion: "2026.10.01-1:acme-5000-v1"}
	renewed := rule
	renewed.definitionVersion = "2026.10.31-2:acme-5000-v1"
	renewed.tonerStrategy = "builtin:standard"
	if rule.counterRule() != renewed.counterRule() {
		t.Fatal("renewing the bundle or changing toner collection must keep the counter rule")
	}
	changed := rule
	changed.scalarCounter = &modeldefs.ScalarCounterDefinition{Metrics: []modeldefs.ScalarCounterMetric{
		{Metric: "total", Aggregation: "first", ValueType: "integer", OIDs: []string{"1.3.6.1.4.1.55555.2.1"}},
	}}
	if rule.counterRule() == changed.counterRule() {
		t.Fatal("a different counter OID must change the counter rule")
	}
	if !strings.HasPrefix(rule.counterRule(), "rule:acme-5000-v1:") || len(rule.counterRule()) > proto.MaxCounterRuleBytes {
		t.Fatalf("rule identity = %q", rule.counterRule())
	}
	long := collectorPlan{ruleID: strings.Repeat("x", 120)}
	if len(long.counterRule()) > proto.MaxCounterRuleBytes {
		t.Fatalf("long rule identity exceeds the wire cap: %d", len(long.counterRule()))
	}
}

func TestPolledCounterReadingsCarryTheCounterRule(t *testing.T) {
	a := newTestAgent(t)
	a.dialFn = func(d *device) (snmp.Session, error) {
		return &serialFakeSession{serial: d.serial, total: 1234}, nil
	}
	d := &device{serial: "RULE-1", host: "192.0.2.60"}
	a.devices[d.serial] = d

	a.pollCountersFor(context.Background(), []*device{d}, true)

	var readings []proto.CounterReading
	for _, batch := range batchesOfKind(t, a, proto.KindCounters) {
		readings = append(readings, batch.Counters...)
	}
	if len(readings) == 0 {
		t.Fatal("no counter reading queued")
	}
	if readings[0].CounterRule != "builtin:builtin:auto:mono=false" {
		t.Fatalf("counter_rule = %q", readings[0].CounterRule)
	}
}
