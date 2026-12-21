package agent

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/knownprinters"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func minVersionHints(now time.Time) []knownprinters.Hint {
	v1 := knownSNMPHint("SNMP-V1", "192.168.1.41", now.Add(-time.Hour))
	v1.SNMPVersion = snmp.V1
	v2c := knownSNMPHint("SNMP-V2C", "192.168.1.42", now.Add(-time.Hour))
	v3 := knownSNMPHint("SNMP-V3", "192.168.1.43", now.Add(-time.Hour))
	v3.SNMPVersion, v3.CommunityIndex = snmp.V3, -1
	ipp := knownSNMPHint("IPP-WITH-V1", "192.168.1.44", now.Add(-time.Hour))
	ipp.SNMPVersion, ipp.IdentitySource = snmp.V1, discovery.IdentitySourceIPP
	return []knownprinters.Hint{v1, v2c, v3, ipp}
}

func restoreUnderMinVersion(t *testing.T, minVersion string, v3 *snmp.V3Credentials) map[string]*device {
	t.Helper()
	cfg := knownPrinterTestConfig(t.TempDir())
	cfg.SNMP.MinVersion = minVersion
	cfg.SNMP.V3 = v3
	store := knownprinters.NewStore(cfg.KnownDevicesPath())
	if err := store.Save(minVersionHints(time.Now().UTC())); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	a := newTestAgent(t)
	a.cfg = cfg
	a.baselines = map[string]resetstate.Baseline{}
	a.knownPrinters = store
	a.restoreKnownDevices()
	restored := map[string]*device{}
	for _, d := range a.snapshotDevices() {
		restored[d.serial] = d
	}
	return restored
}

// ADR-0090
func TestKnownPrinterRestoreHonoursTheSNMPMinimumVersion(t *testing.T) {
	creds := &snmp.V3Credentials{Username: "monitor"}
	tests := []struct {
		name       string
		minVersion string
		noV3       bool
		want       []string
	}{
		{name: "v1 keeps every route", minVersion: "v1", want: []string{"SNMP-V1", "SNMP-V2C", "SNMP-V3"}},
		{name: "empty without v3 credentials is v1", minVersion: "", noV3: true, want: []string{"SNMP-V1", "SNMP-V2C"}},
		{name: "empty with v3 credentials is v3", minVersion: "", want: []string{"SNMP-V3"}},
		{name: "v2c drops the v1 route", minVersion: "v2c", want: []string{"SNMP-V2C", "SNMP-V3"}},
		{name: "v3 drops every community route", minVersion: "v3", want: []string{"SNMP-V3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v3 := creds
			if tt.noV3 {
				v3 = nil
			}
			restored := restoreUnderMinVersion(t, tt.minVersion, v3)
			effective := snmp.Version(tt.minVersion)
			if tt.minVersion == "" && v3 != nil {
				effective = snmp.V3
			}
			for _, serial := range []string{"SNMP-V1", "SNMP-V2C", "SNMP-V3"} {
				_, got := restored[serial]
				want := false
				for _, w := range tt.want {
					want = want || w == serial
				}
				if got != want {
					t.Errorf("%s restored = %v, want %v", serial, got, want)
				}
			}
			for serial, d := range restored {
				if !effective.Permits(d.version) && d.snmpAvailable {
					t.Errorf("%s restored with a %s route under min_version %q", serial, d.version, tt.minVersion)
				}
			}
			ipp, ok := restored["IPP-WITH-V1"]
			if !ok {
				t.Fatal("the IPP-identity printer was not restored")
			}
			wantSNMP := effective.Permits(snmp.V1)
			if ipp.snmpAvailable != wantSNMP || (!wantSNMP && ipp.community != "") {
				t.Fatalf("IPP printer snmpAvailable = %v community = %q, want snmpAvailable %v and no community",
					ipp.snmpAvailable, ipp.community, wantSNMP)
			}
		})
	}
}

// ADR-0090
func TestKnownPrinterRestoreRestoresNothingWithoutV3Credentials(t *testing.T) {
	if restored := restoreUnderMinVersion(t, "v3", nil); len(restored) != 0 {
		t.Fatalf("restored %d printers under min_version v3 without credentials, want 0", len(restored))
	}
}

// ADR-0090
func TestDiscoveryUnderV3WithoutCredentialsContactsNoHost(t *testing.T) {
	a := discoveryProgressAgent(t, t.TempDir())
	a.cfg.CIDRs = []string{"10.0.0.0/29"}
	a.cfg.SNMP.MinVersion = "v3"
	var dials atomic.Int64
	a.prober = discovery.NewProber(func(snmp.Config) (snmp.Session, error) {
		dials.Add(1)
		return nil, errors.New("offline")
	}, []string{"public"}, nil, time.Millisecond, 0)

	if !a.attemptDiscovery(context.Background()) {
		t.Fatal("the empty sweep did not complete")
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("dialed %d SNMP sessions, want 0", n)
	}
	if devices := a.snapshotDevices(); len(devices) != 0 {
		t.Fatalf("registered %d printers, want 0", len(devices))
	}
	if state := a.heartbeatHealth().DiscoveryState; state != "complete" {
		t.Fatalf("discovery_state = %q, want complete", state)
	}

	a.cfg.SNMP.MinVersion = "v1"
	a.attemptDiscovery(context.Background())
	if dials.Load() == 0 {
		t.Fatal("the v1 control sweep dialed nothing; the fixture proves nothing")
	}
}
