package agent

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/knownprinters"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestKnownPrinterRestartRestoresOverdueReadsWithoutPersistingSNMPCredential(t *testing.T) {
	dataDir := t.TempDir()
	cfg := knownPrinterTestConfig(dataDir)
	now := time.Now().UTC()

	beforeRestart := newTestAgent(t)
	beforeRestart.cfg = cfg
	beforeRestart.knownPrinters = knownprinters.NewStore(cfg.KnownDevicesPath())
	known := &device{
		serial: "RESTART-1", manufacturer: "Kyocera", model: "TASKalfa", host: "192.168.1.20",
		version: snmp.V2c, community: "private-community", snmpAvailable: true,
		identitySource: discovery.IdentitySourceSNMP,
		lastSeenAt:     now.Add(-time.Hour), lastCounterAt: now.Add(-25 * time.Hour),
		lastSupplyAt: now.Add(-25 * time.Hour), primed: true,
	}
	beforeRestart.devices[deviceKey(known.manufacturer, known.serial)] = known
	beforeRestart.persistKnownDevices()

	raw, err := os.ReadFile(cfg.KnownDevicesPath()) //nolint:gosec // test-owned temporary path
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if strings.Contains(string(raw), "private-community") {
		t.Fatal("known-device state contains the SNMP community secret")
	}

	afterRestart := newTestAgent(t)
	afterRestart.cfg = cfg
	afterRestart.baselines = map[string]resetstate.Baseline{}
	afterRestart.knownPrinters = knownprinters.NewStore(cfg.KnownDevicesPath())
	afterRestart.restoreKnownDevices()
	restored := afterRestart.snapshotDevices()
	if len(restored) != 1 {
		t.Fatalf("restored devices = %d, want 1", len(restored))
	}
	restoredDevice := restored[0]
	if restoredDevice.community != "private-community" || !restoredDevice.counterCatchupPending || !restoredDevice.supplyCatchupPending {
		t.Fatalf("restored device = %+v", restoredDevice)
	}

	fake := &tierFakeSession{
		serial: restoredDevice.serial, printerStatus: 3, lifeCount: 4321, tonerLevel: 68,
	}
	afterRestart.dialFn = func(*device) (snmp.Session, error) { return fake, nil }
	afterRestart.pollStatusFor(context.Background(), restored, false)
	if restoredDevice.counterCatchupPending || restoredDevice.supplyCatchupPending {
		t.Fatalf("restored overdue reads remained pending: counter=%t supply=%t",
			restoredDevice.counterCatchupPending, restoredDevice.supplyCatchupPending)
	}
	if got := batchesOfKind(t, afterRestart, proto.KindCounters); len(got) != 1 {
		t.Fatalf("restored counter catch-up batches = %d, want 1", len(got))
	}
	if got := batchesOfKind(t, afterRestart, proto.KindSupplies); len(got) != 1 {
		t.Fatalf("restored supply catch-up batches = %d, want 1", len(got))
	}
	persisted, loadErr := afterRestart.knownPrinters.Load()
	if loadErr != nil || len(persisted) != 1 || persisted[0].CounterPending || persisted[0].SupplyPending ||
		persisted[0].LastCounterAt.IsZero() || persisted[0].LastSupplyAt.IsZero() {
		t.Fatalf("post-catch-up state = %+v, %v", persisted, loadErr)
	}
}

func TestKnownPrinterRestoreRejectsOutOfScopeStaleAndDisabledIPPDevices(t *testing.T) {
	dataDir := t.TempDir()
	cfg := knownPrinterTestConfig(dataDir)
	cfg.IPP.Disabled = true
	now := time.Now().UTC()
	store := knownprinters.NewStore(cfg.KnownDevicesPath())
	hints := []knownprinters.Hint{
		knownSNMPHint("OUTSIDE", "10.0.0.20", now.Add(-time.Hour)),
		knownSNMPHint("STALE", "192.168.1.21", now.Add(-8*24*time.Hour)),
		{
			Serial: "IPP-DISABLED", Host: "192.168.1.22", CommunityIndex: -1,
			IdentitySource: discovery.IdentitySourceIPP,
			IPPTarget:      knownprinters.Target{Host: "192.168.1.22"}, LastSeenAt: now.Add(-time.Hour),
		},
	}
	if err := store.Save(hints); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	agent := newTestAgent(t)
	agent.cfg = cfg
	agent.baselines = map[string]resetstate.Baseline{}
	agent.knownPrinters = store
	agent.restoreKnownDevices()
	if got := agent.snapshotDevices(); len(got) != 0 {
		t.Fatalf("unsafe known devices restored = %+v", got)
	}
}

func TestKnownPrinterRestoreKeepsRecentOfflineDeviceBeyondLegacyMissLimit(t *testing.T) {
	dataDir := t.TempDir()
	cfg := knownPrinterTestConfig(dataDir)
	now := time.Now().UTC()
	store := knownprinters.NewStore(cfg.KnownDevicesPath())
	if err := store.Save([]knownprinters.Hint{
		knownSNMPHint("RECENT-OFFLINE", "192.168.1.30", now.Add(-2*time.Hour)),
	}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	agent := newTestAgent(t)
	agent.cfg = cfg
	agent.baselines = map[string]resetstate.Baseline{}
	agent.knownPrinters = store
	agent.restoreKnownDevices()
	devices := agent.snapshotDevices()
	if len(devices) != 1 || !devices[0].counterCatchupPending || !devices[0].supplyCatchupPending {
		t.Fatalf("recent offline device was forgotten: %+v", devices)
	}
}

func TestKnownPrinterRestoreIPPUSBRequiresExplicitLivePermission(t *testing.T) {
	dataDir := t.TempDir()
	cfg := knownPrinterTestConfig(dataDir)
	cfg.LocalConnector.IPPUSBEnabled = true
	now := time.Now().UTC()
	store := knownprinters.NewStore(cfg.KnownDevicesPath())
	hint := knownprinters.Hint{
		Serial: "USB-RESTORE-1", Manufacturer: "Example", Host: "127.0.0.1",
		CommunityIndex: -1, IdentitySource: discovery.IdentitySourceIPP, LastSeenAt: now.Add(-time.Hour),
		IPPTarget: knownprinters.Target{
			Host: "127.0.0.1", Port: 60042, ResourcePath: "/ipp/print",
			Transport: printeripp.TransportIPPUSB, ConnectorSerial: "USB-RESTORE-1",
			ConnectorHWID: "1234&abcd",
		},
	}
	if err := store.Save([]knownprinters.Hint{hint}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	agent := newTestAgent(t)
	agent.cfg = cfg
	agent.baselines = map[string]resetstate.Baseline{}
	agent.knownPrinters = store
	agent.restoreKnownDevices()
	devices := agent.snapshotDevices()
	if len(devices) != 1 || !devices[0].ippTarget.IsIPPUSB() || devices[0].ref().IPAddress != "" {
		t.Fatalf("restored IPP-over-USB device = %+v", devices)
	}

	disabledAgent := newTestAgent(t)
	disabledAgent.cfg = knownPrinterTestConfig(dataDir)
	disabledAgent.baselines = map[string]resetstate.Baseline{}
	disabledAgent.knownPrinters = store
	disabledAgent.restoreKnownDevices()
	if got := disabledAgent.snapshotDevices(); len(got) != 0 {
		t.Fatalf("disabled connector restored local route = %+v", got)
	}
}

func TestPendingCatchupDevicesSelectsOnlyOverdueRestoredWork(t *testing.T) {
	agent := newTestAgent(t)
	counterDue := &device{serial: "COUNTER", counterCatchupPending: true}
	supplyDue := &device{serial: "SUPPLY", supplyCatchupPending: true}
	current := &device{serial: "CURRENT"}
	agent.devices = map[string]*device{
		"counter": counterDue,
		"supply":  supplyDue,
		"current": current,
	}

	pending := agent.pendingCatchupDevices()
	if len(pending) != 2 {
		t.Fatalf("pending devices = %d, want 2", len(pending))
	}
	seen := map[*device]bool{}
	for _, device := range pending {
		seen[device] = true
	}
	if !seen[counterDue] || !seen[supplyDue] || seen[current] {
		t.Fatalf("pending selection = %+v", seen)
	}
}

func TestKnownPrinterRestoreFailsOpenToFreshDiscoveryWhenStateIsCorrupt(t *testing.T) {
	dataDir := t.TempDir()
	cfg := knownPrinterTestConfig(dataDir)
	if err := os.WriteFile(cfg.KnownDevicesPath(), []byte(`{"version":1,"hints":[],"unknown":true}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	agent := newTestAgent(t)
	agent.cfg = cfg
	agent.baselines = map[string]resetstate.Baseline{}
	agent.knownPrinters = knownprinters.NewStore(cfg.KnownDevicesPath())
	agent.restoreKnownDevices()
	if len(agent.snapshotDevices()) != 0 {
		t.Fatal("corrupt known-device state restored a target")
	}
}

func TestKnownPrinterEmptyTransientSnapshotDoesNotEraseState(t *testing.T) {
	dataDir := t.TempDir()
	cfg := knownPrinterTestConfig(dataDir)
	store := knownprinters.NewStore(cfg.KnownDevicesPath())
	if err := store.Save([]knownprinters.Hint{
		knownSNMPHint("PRESERVE", "192.168.1.31", time.Now().UTC().Add(-time.Hour)),
	}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	agent := newTestAgent(t)
	agent.cfg = cfg
	agent.knownPrinters = store
	agent.persistKnownDevices()
	hints, err := store.Load()
	if err != nil || len(hints) != 1 || hints[0].Serial != "PRESERVE" {
		t.Fatalf("transient empty snapshot erased state: %+v, %v", hints, err)
	}

	agent.persistKnownDevicesAllowEmpty()
	hints, err = store.Load()
	if err != nil || len(hints) != 0 {
		t.Fatalf("authoritative empty snapshot was not persisted: %+v, %v", hints, err)
	}
}

func TestKnownPrinterExactStatusProofRefreshesDurableLastSeen(t *testing.T) {
	dataDir := t.TempDir()
	cfg := knownPrinterTestConfig(dataDir)
	now := time.Now().UTC()
	storedLastSeen := now.Add(-time.Hour)
	hint := knownSNMPHint("STATUS-ONLY", "192.168.1.32", storedLastSeen)
	hint.CounterPending = false
	hint.SupplyPending = false
	hint.LastCounterAt = now
	hint.LastSupplyAt = now
	store := knownprinters.NewStore(cfg.KnownDevicesPath())
	if err := store.Save([]knownprinters.Hint{hint}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	agent := newTestAgent(t)
	agent.cfg = cfg
	agent.baselines = map[string]resetstate.Baseline{}
	agent.knownPrinters = store
	agent.restoreKnownDevices()
	devices := agent.snapshotDevices()
	if len(devices) != 1 || devices[0].counterCatchupPending || devices[0].supplyCatchupPending {
		t.Fatalf("restored status-only device = %+v", devices)
	}
	agent.dialFn = func(*device) (snmp.Session, error) {
		return &tierFakeSession{serial: "STATUS-ONLY", printerStatus: 3}, nil
	}
	agent.pollStatusFor(context.Background(), devices, false)

	hints, err := store.Load()
	if err != nil || len(hints) != 1 || !hints[0].LastSeenAt.After(storedLastSeen) {
		t.Fatalf("durable last-seen was not refreshed: %+v, %v", hints, err)
	}
}

func knownPrinterTestConfig(dataDir string) *config.Config {
	return &config.Config{
		DataDir: dataDir, CIDRs: []string{"192.168.1.0/24"},
		SNMP: config.SNMPConfig{
			Communities: []string{"public", "private-community"}, TimeoutSeconds: 2, Retries: 1,
		},
		Intervals: config.Intervals{
			CountersMinutes: 1440, SuppliesMinutes: 1440, StatusMinutes: 15,
			HeartbeatMinutes: 5, DiscoveryMinutes: 30, ReportTime: "08:00", Timezone: "UTC",
		},
		Discovery: config.DiscoveryConfig{Concurrency: 16, ProbeDelayMs: 50, MaxHosts: 8192},
	}
}

func knownSNMPHint(serial, host string, lastSeen time.Time) knownprinters.Hint {
	return knownprinters.Hint{
		Serial: serial, Manufacturer: "Kyocera", Host: host, SNMPAvailable: true,
		SNMPVersion: snmp.V2c, CommunityIndex: 0, IdentitySource: discovery.IdentitySourceSNMP,
		IPPTarget: knownprinters.Target{Host: host}, LastSeenAt: lastSeen,
		CounterPending: true, SupplyPending: true,
	}
}
