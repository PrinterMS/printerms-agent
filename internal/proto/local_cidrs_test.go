package proto

import (
	"fmt"
	"testing"
)

func TestHeartbeatLocalCIDRsValidation(t *testing.T) {
	tooMany := make([]string, MaxLocalCIDRs+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("10.0.%d.1", i)
	}
	for name, test := range map[string]struct {
		cidrs []string
		valid bool
	}{
		"absent":           {nil, true},
		"bare and prefix":  {[]string{"192.168.60.41", "192.168.61.0/24", "10.0.0.0/16", "10.1.2.3/32"}, true},
		"unmasked prefix":  {[]string{"192.168.61.5/24"}, false},
		"too broad":        {[]string{"10.0.0.0/8"}, false},
		"ipv6":             {[]string{"fd00::1"}, false},
		"whitespace":       {[]string{" 192.168.61.50"}, false},
		"duplicate":        {[]string{"192.168.61.50", "192.168.61.50"}, false},
		"not an address":   {[]string{"printer"}, false},
		"too many entries": {tooMany, false},
	} {
		batch := TelemetryBatch{BatchID: "b", Kind: KindHeartbeat, Health: &AgentHealth{LocalCIDRs: test.cidrs}}
		if err := batch.Validate(); (err == nil) != test.valid {
			t.Errorf("%s: Validate() = %v, want valid=%v", name, err, test.valid)
		}
	}
}
