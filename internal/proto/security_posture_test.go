package proto

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestHeartbeatPostureRoundTripsAndIsOmittedWhenUnset(t *testing.T) {
	unset, err := json.Marshal(AgentHealth{DiscoveryState: "idle"})
	if err != nil {
		t.Fatal(err)
	}
	var unsetFields map[string]any
	if err := json.Unmarshal(unset, &unsetFields); err != nil {
		t.Fatal(err)
	}
	for name, wire := range map[string]string{
		"scan scope": `{"security_protocol":1,"scan_range_policy":"bounded","update_mode":"approval",` +
			`"rejected_cidrs":["8.8.8.0/24","169.254.169.254"],"rejected_cidrs_unparsed":2,"out_of_scope_devices":3}`,
		"SNMP":  `{"snmp_min_version":"v3","snmp_weak_v3_crypto":false}`,
		"token": `{"token_storage":"file","token_dpapi_read":false}`,
	} {
		t.Run(name, func(t *testing.T) {
			var health AgentHealth
			if err := json.Unmarshal([]byte(wire), &health); err != nil {
				t.Fatalf("decode: %v", err)
			}
			encoded, err := json.Marshal(health)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			var want, got map[string]any
			if err := json.Unmarshal([]byte(wire), &want); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(encoded, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("posture did not survive a round trip:\n got  %v\n want %v", got, want)
			}
			batch := TelemetryBatch{BatchID: "b", Kind: KindHeartbeat, Health: &health}
			if err := batch.Validate(); err != nil {
				t.Fatalf("a heartbeat with the posture must validate: %v", err)
			}
			for field := range want {
				if _, present := unsetFields[field]; present {
					t.Errorf("%s is present on a health value that sets no posture", field)
				}
			}
		})
	}
}
