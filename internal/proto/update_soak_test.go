package proto

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAgentUpdateHealthCarriesNotBefore(t *testing.T) {
	raw, err := json.Marshal(AgentUpdateHealth{
		State: "soak_waiting", TargetVersion: "2.0.0", ManifestSequence: 2, NotBefore: "2026-10-22T08:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"not_before":"2026-10-22T08:00:00Z"`) {
		t.Fatalf("not_before missing from the wire form: %s", raw)
	}
	raw, err = json.Marshal(AgentUpdateHealth{State: "installing", TargetVersion: "2.0.0", ManifestSequence: 2})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "not_before") {
		t.Fatalf("empty not_before must be omitted: %s", raw)
	}
}

func TestValidateSoakWaitingHeartbeat(t *testing.T) {
	valid := updateHeartbeat(AgentUpdateHealth{
		State: "soak_waiting", TargetVersion: "2.0.0", ManifestSequence: 2, NotBefore: "2026-10-22T08:00:00Z",
	})
	if err := valid.Validate(); err != nil {
		t.Fatalf("soak_waiting heartbeat rejected: %v", err)
	}
	withoutDeadline := updateHeartbeat(AgentUpdateHealth{State: "soak_waiting", TargetVersion: "2.0.0", ManifestSequence: 2})
	if err := withoutDeadline.Validate(); err != nil {
		t.Fatalf("soak_waiting without a deadline rejected: %v", err)
	}

	for name, update := range map[string]AgentUpdateHealth{
		"not_before on another state": {State: "manifest_verified", TargetVersion: "2.0.0", ManifestSequence: 2, NotBefore: "2026-10-22T08:00:00Z"},
		"not_before not RFC3339":      {State: "soak_waiting", TargetVersion: "2.0.0", ManifestSequence: 2, NotBefore: "tomorrow"},
		"failure code on soak":        {State: "soak_waiting", TargetVersion: "2.0.0", ManifestSequence: 2, FailureCode: "install"},
		"detail without code on soak": {State: "soak_waiting", TargetVersion: "2.0.0", ManifestSequence: 2, FailureDetail: "dns"},
	} {
		t.Run(name, func(t *testing.T) {
			batch := updateHeartbeat(update)
			if err := batch.Validate(); err == nil {
				t.Fatalf("accepted %+v", update)
			}
		})
	}
}
