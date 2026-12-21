package agent

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestHeartbeatReportsTheScanScopePosture(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyBounded, "192.168.1.0/24")
	a.cfg.Updates.Mode = config.UpdateModeManaged

	fields := heartbeatFields(t, a)
	if got := numberField(fields, "security_protocol"); got != 1 {
		t.Fatalf("security_protocol = %v, want 1", fields["security_protocol"])
	}
	if got := fields["scan_range_policy"]; got != config.ScanRangePolicyBounded {
		t.Fatalf("scan_range_policy = %v, want %q", got, config.ScanRangePolicyBounded)
	}
	if got := fields["update_mode"]; got != config.UpdateModeManaged {
		t.Fatalf("update_mode = %v, want %q", got, config.UpdateModeManaged)
	}
	if _, present := fields["rejected_cidrs"]; present {
		t.Fatalf("rejected_cidrs = %v, want it omitted when nothing was rejected", fields["rejected_cidrs"])
	}
}

func TestHeartbeatPostureDefaultsToTheOpenPolicy(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")

	fields := heartbeatFields(t, a)
	if got := fields["scan_range_policy"]; got != config.ScanRangePolicyOpen {
		t.Fatalf("scan_range_policy = %v, want %q for a config without remote_config.scan_ranges", got, config.ScanRangePolicyOpen)
	}
	if got := fields["update_mode"]; got != a.cfg.UpdateMode() {
		t.Fatalf("update_mode = %v, want the effective local mode %q", got, a.cfg.UpdateMode())
	}
}

func TestHeartbeatSendsAtMostSixtyFourRejectedRanges(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyOpen, "192.168.1.0/24")
	cloud := []string{"192.168.1.0/25"}
	for i := 0; i < 100; i++ {
		cloud = append(cloud, fmt.Sprintf("8.8.%d.5/24", i))
	}
	cloud = append(cloud, "2001:db8::/32", "fd00:aaaa:bbbb:cccc:dddd:eeee:ffff:1/128")

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: cloud})

	rejected := rejectedCIDRsOf(t, a)
	if len(rejected) == 0 || len(rejected) > 64 {
		t.Fatalf("rejected_cidrs has %d entries, want 1 to 64", len(rejected))
	}
	for _, entry := range rejected {
		if len(entry) > 64 {
			t.Errorf("rejected entry %q is %d bytes, want at most 64", entry, len(entry))
		}
		if strings.HasPrefix(entry, "8.8.") && !strings.HasSuffix(entry, ".0/24") {
			t.Errorf("rejected entry %q is not canonical", entry)
		}
		if slices.Contains(cloud, entry) && strings.Contains(entry, ".5/24") {
			t.Errorf("rejected entry %q was reported as received, not canonicalised", entry)
		}
	}
	if got := heartbeatFields(t, a)["security_protocol"]; got != float64(1) {
		t.Fatalf("security_protocol = %v, want 1", got)
	}
}

func TestHeartbeatReportsTheSNMPPosture(t *testing.T) {
	tests := []struct {
		name        string
		minVersion  string
		allowWeak   bool
		wantVersion string
	}{
		{name: "v1 default", minVersion: "v1", wantVersion: "v1"},
		{name: "v2c", minVersion: "v2c", wantVersion: "v2c"},
		{name: "v3", minVersion: "v3", wantVersion: "v3"},
		{name: "v3 with weak crypto allowed", minVersion: "v3", allowWeak: true, wantVersion: "v3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := scopedAgent(t, "192.168.1.0/24")
			a.cfg.SNMP.MinVersion = tt.minVersion
			a.cfg.SNMP.AllowWeakV3Crypto = tt.allowWeak

			fields := heartbeatFields(t, a)
			if got := fields["snmp_min_version"]; got != tt.wantVersion {
				t.Fatalf("snmp_min_version = %v, want %q", got, tt.wantVersion)
			}
			got, present := fields["snmp_weak_v3_crypto"]
			if !present {
				t.Fatal("snmp_weak_v3_crypto is missing: a false value must still be reported so the UI can tell strict from unknown")
			}
			if got != tt.allowWeak {
				t.Fatalf("snmp_weak_v3_crypto = %v, want %v", got, tt.allowWeak)
			}
		})
	}
}

func TestHeartbeatReportsTheTokenStorage(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")

	fields := heartbeatFields(t, a)
	if got := fields["token_storage"]; got != "file" {
		t.Fatalf("token_storage = %v, want %q while the token is still written as plaintext", got, "file")
	}
	got, present := fields["token_dpapi_read"]
	if runtime.GOOS == "windows" {
		if got != true {
			t.Fatalf("token_dpapi_read = %v (present=%v), want true on Windows", got, present)
		}
		return
	}
	if present && got != false {
		t.Fatalf("token_dpapi_read = %v, want it absent or false where DPAPI does not exist", got)
	}
}
