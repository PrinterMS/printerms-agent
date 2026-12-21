package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func discoveryProgressAgent(t *testing.T, dataDir string) *Agent {
	t.Helper()
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: dataDir, CIDRs: []string{"10.0.0.0/24"}, Discovery: config.DiscoveryConfig{MaxHosts: 10, Concurrency: 2}}
	a.remoteConfigSeen.Store(true)
	a.prober = discovery.NewProber(func(snmp.Config) (snmp.Session, error) { return nil, errors.New("offline") }, []string{"public"}, nil, time.Millisecond, 0)
	return a
}

func TestDiscoveryCheckpointRestartsAndScopeChanges(t *testing.T) {
	dir := t.TempDir()
	a := discoveryProgressAgent(t, dir)
	first := a.planDiscoveryWindow(a.cfg.CIDRs)
	if first.hosts[0] != "10.0.0.1" {
		t.Fatal(first.hosts)
	}
	a.completeDiscoveryWindow(first)
	restarted := discoveryProgressAgent(t, dir)
	second := restarted.planDiscoveryWindow(restarted.cfg.CIDRs)
	if second.hosts[0] != "10.0.0.11" {
		t.Fatalf("restart lost checkpoint: %v", second.hosts)
	}
	changed := restarted.planDiscoveryWindow([]string{"10.1.0.0/24"})
	if changed.hosts[0] != "10.1.0.1" {
		t.Fatal("scope change reused old offset")
	}
	if err := atomicfile.ValidatePrivate(filepath.Join(dir, "discovery_progress.json")); err != nil {
		t.Fatalf("checkpoint permissions: %v", err)
	}
}

func TestDiscoveryInterruptedWindowDoesNotAdvanceOrEvict(t *testing.T) {
	a := discoveryProgressAgent(t, t.TempDir())
	a.devices["pending"] = &device{host: "10.0.0.200", serial: "pending", lastSeenAt: time.Now().Add(-2 * knownPrinterRetention)}
	before := a.planDiscoveryWindow(a.cfg.CIDRs)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.runDiscovery(ctx)
	if a.discoveryCheckpoint.Next != 0 {
		t.Fatal("cancelled sweep committed its window")
	}
	after := a.planDiscoveryWindow(a.cfg.CIDRs)
	if !slices.Equal(before.hosts, after.hosts) {
		t.Fatal("cancelled window skipped hosts")
	}
	if a.devices["pending"] == nil {
		t.Fatal("cancelled sweep evicted a printer")
	}
	a.runDiscovery(context.Background())
	if a.discoveryCheckpoint.Next != 10 {
		t.Fatalf("completed sweep offset=%d", a.discoveryCheckpoint.Next)
	}
	if a.devices["pending"] == nil {
		t.Fatal("unprobed printer was aged out")
	}
}

func TestDiscoveryCorruptCheckpointIsOnlyAHint(t *testing.T) {
	for _, raw := range []string{"not json", `{"scope":"untrusted","next":99999}`, string(make([]byte, 2048))} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "discovery_progress.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		a := discoveryProgressAgent(t, dir)
		window := a.planDiscoveryWindow(a.cfg.CIDRs)
		if window.hosts[0] != "10.0.0.1" || len(window.hosts) != 10 {
			t.Fatal(window.hosts)
		}
	}
}
