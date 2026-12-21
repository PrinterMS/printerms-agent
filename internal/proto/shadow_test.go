package proto

import (
	"testing"
	"time"
)

func validShadowReading() ShadowCounterReading {
	total, mono, color := int64(150), int64(100), int64(50)
	return ShadowCounterReading{
		Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now().Add(-time.Minute),
		DefinitionID: "km-c300i-trial", BundleVersion: "2026.10.01-4", Total: &total, Mono: &mono, Color: &color,
	}
}

func TestShadowCounterBatchMatchesTheServerContract(t *testing.T) {
	batch := TelemetryBatch{BatchID: "b", Kind: KindShadowCounters, ShadowCounters: []ShadowCounterReading{validShadowReading()}}
	if err := batch.Validate(); err != nil {
		t.Fatalf("valid shadow batch: %v", err)
	}
	negative := int64(-1)
	for name, mutate := range map[string]func(*ShadowCounterReading){
		"bad id":       func(r *ShadowCounterReading) { r.DefinitionID = "UPPER" },
		"bad version":  func(r *ShadowCounterReading) { r.BundleVersion = "" },
		"no counter":   func(r *ShadowCounterReading) { r.Total, r.Mono, r.Color = nil, nil, nil },
		"negative":     func(r *ShadowCounterReading) { r.Mono = &negative },
		"no serial":    func(r *ShadowCounterReading) { r.Device.Serial = "" },
		"no timestamp": func(r *ShadowCounterReading) { r.CapturedAt = time.Time{} },
	} {
		reading := validShadowReading()
		mutate(&reading)
		bad := TelemetryBatch{BatchID: "b", Kind: KindShadowCounters, ShadowCounters: []ShadowCounterReading{reading}}
		if err := bad.Validate(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	duplicate := TelemetryBatch{BatchID: "b", Kind: KindShadowCounters,
		ShadowCounters: []ShadowCounterReading{validShadowReading(), validShadowReading()}}
	if err := duplicate.Validate(); err == nil {
		t.Fatal("duplicate device/definition accepted")
	}
	mixed := TelemetryBatch{BatchID: "b", Kind: KindSupplies, ShadowCounters: []ShadowCounterReading{validShadowReading()}}
	if err := mixed.Validate(); err == nil {
		t.Fatal("shadow readings in another kind accepted")
	}
	heartbeat := TelemetryBatch{BatchID: "b", Kind: KindHeartbeat, ShadowCounters: []ShadowCounterReading{validShadowReading()}}
	if err := heartbeat.Validate(); err == nil {
		t.Fatal("shadow readings in a heartbeat accepted")
	}
	for protocol, valid := range map[int]bool{0: true, ShadowProtocol: true, 2: false} {
		batch := TelemetryBatch{BatchID: "b", Kind: KindHeartbeat, Health: &AgentHealth{ModelDefinitionShadowProtocol: protocol}}
		if err := batch.Validate(); (err == nil) != valid {
			t.Fatalf("shadow protocol %d: %v", protocol, err)
		}
	}
}
