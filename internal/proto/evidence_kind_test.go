package proto

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestEvidenceBatchesCarryAtMostEightObjects(t *testing.T) {
	batch := TelemetryBatch{AgentVersion: "2.1.0", BatchID: "b1", Kind: KindEvidence, CapturedAt: time.Now()}
	for range maxEvidenceReadings {
		batch.Evidence = append(batch.Evidence, json.RawMessage(`{"device":{"serial":"Z999ZZ00001"}}`))
	}
	if err := batch.Validate(); err != nil || batch.DeviceCount() != maxEvidenceReadings {
		t.Fatalf("eight readings are valid: %v", err)
	}
	batch.Evidence = append(batch.Evidence, json.RawMessage(`{}`))
	if err := batch.Validate(); err == nil || !strings.Contains(err.Error(), "max 8") {
		t.Fatalf("nine readings = %v", err)
	}
	batch.Evidence = []json.RawMessage{json.RawMessage(`[1]`)}
	if err := batch.Validate(); err == nil {
		t.Fatal("a reading must be a JSON object")
	}
	counters := TelemetryBatch{AgentVersion: "2.1.0", BatchID: "b2", Kind: KindCounters, CapturedAt: time.Now(),
		Evidence: []json.RawMessage{json.RawMessage(`{}`)}}
	if err := counters.Validate(); err == nil {
		t.Fatal("evidence rides only in an evidence batch")
	}
}
