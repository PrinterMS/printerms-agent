package proto

import "testing"

func TestCounterIntervalCapabilityBounds(t *testing.T) {
	for minutes, valid := range map[int]bool{
		0: true, 60: true, MaxCounterIntervalCapabilityMinutes: true,
		-1: false, MaxCounterIntervalCapabilityMinutes + 1: false,
	} {
		batch := TelemetryBatch{BatchID: "b", Kind: KindHeartbeat, Health: &AgentHealth{CounterIntervalMinMinutes: minutes}}
		if err := batch.Validate(); (err == nil) != valid {
			t.Fatalf("counter_interval_min_minutes %d: %v", minutes, err)
		}
	}
}
