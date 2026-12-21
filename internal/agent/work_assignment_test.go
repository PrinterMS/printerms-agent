package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/worklease"
)

func managedConfig(generation int64, buckets []int, cidrs ...string) client.RemoteConfig {
	return client.RemoteConfig{Role: roleActive, CIDRs: cidrs, ControlRequestedAt: time.Now(), WorkAssignmentRequired: true,
		WorkAssignment: &worklease.Assignment{Protocol: 1, Generation: generation, Buckets: buckets, LeaseMilliseconds: 180000}}
}

func TestSharedAgentsCollectOneThousandPrintersExactlyOnceAcrossAllTiers(t *testing.T) {
	ctx := context.Background()
	counts := map[string]map[string]int{proto.KindCounters: {}, proto.KindSupplies: {}, proto.KindStatus: {}}
	for owner := 0; owner < 2; owner++ {
		a := enterpriseTestAgent(t, t.TempDir())
		var recovered atomic.Bool
		recovered.Store(true)
		installEnterpriseTransports(a, &recovered)
		for i := 0; i < 1000; i++ {
			host := fmt.Sprintf("10.42.%d.%d", i/250, i%250+1)
			d := &device{serial: fmt.Sprintf("ENTERPRISE-%04d", i), host: host, manufacturer: "Example", model: "Enterprise Printer",
				identitySource: discovery.IdentitySourceSNMP, snmpAvailable: true, version: snmp.V2c, community: "public"}
			if i%5 == 0 {
				d.identitySource = discovery.IdentitySourceIPP
				d.snmpAvailable = false
				d.ippTarget = printeripp.Target{Host: host}
			}
			a.devices[deviceKey(d.manufacturer, d.serial)] = d
		}
		buckets := []int{}
		for b := owner; b < 256; b += 2 {
			buckets = append(buckets, b)
		}
		a.applyRemoteConfig(managedConfig(1, buckets, "10.42.0.0/22"))
		originalDial, originalIPP := a.dialFn, a.ippQueryFn
		a.dialFn = func(d *device) (snmp.Session, error) {
			bucket, _ := worklease.AddressBucket(d.host)
			if bucket%2 != owner {
				t.Errorf("SNMP contacted other owner's printer %s", d.host)
			}
			return originalDial(d)
		}
		a.ippQueryFn = func(ctx context.Context, host, serial string) (printeripp.Snapshot, error) {
			bucket, _ := worklease.AddressBucket(host)
			if bucket%2 != owner {
				t.Errorf("IPP contacted other owner's printer %s", host)
			}
			return originalIPP(ctx, host, serial)
		}
		a.pollCounters(ctx)
		a.pollSupplies(ctx)
		a.pollStatusFor(ctx, a.snapshotDevices(), true)
		for _, batch := range queuedBatches(t, a) {
			if err := batch.Validate(); err != nil {
				t.Fatal(err)
			}
			for _, r := range batch.Counters {
				counts[proto.KindCounters][r.Device.Serial]++
			}
			for _, r := range batch.Supplies {
				counts[proto.KindSupplies][r.Device.Serial]++
			}
			for _, r := range batch.Statuses {
				counts[proto.KindStatus][r.Device.Serial]++
			}
		}
	}
	for kind, bySerial := range counts {
		if len(bySerial) != 1000 {
			t.Fatalf("%s: %d/1000 printers collected", kind, len(bySerial))
		}
		for serial, n := range bySerial {
			if n != 1 {
				t.Fatalf("%s/%s: %d readings", kind, serial, n)
			}
		}
	}
}

func TestManagedWorkRestartNeedsFreshLeaseAndKeepsLegacyFallbackStandby(t *testing.T) {
	a := enterpriseTestAgent(t, t.TempDir())
	bucket, _ := worklease.AddressBucket("10.42.0.1")
	a.applyRemoteConfig(managedConfig(1, []int{bucket}, "10.42.0.0/22"))
	if !a.workLeaseDurable.Load() || a.currentRole() != roleActive {
		t.Fatal("managed handshake not ready")
	}
	if saved, err := a.cfg.LoadAgentRole(); err != nil || saved != roleStandby {
		t.Fatalf("unsafe legacy fallback %q %v", saved, err)
	}
	restarted := New(a.cfg, nil, a.queue, "2.0.0", a.log)
	if restarted.currentRole() != roleStandby {
		t.Fatal("restart resumed an expired memory-only lease")
	}
	restarted.applyRemoteConfig(client.RemoteConfig{Role: roleActive, CIDRs: []string{"10.42.0.0/22"}})
	if restarted.currentRole() != roleStandby {
		t.Fatal("missing lease reopened collection")
	}
	restarted.applyRemoteConfig(managedConfig(2, []int{bucket}, "10.42.0.0/22"))
	if restarted.currentRole() != roleActive {
		t.Fatal("fresh lease did not recover restarted agent")
	}
	if restarted.effectiveInterval(tierHeartbeat) != time.Minute {
		t.Fatal("managed heartbeat cadence exceeds lease budget")
	}
	if err := os.WriteFile(filepath.Join(a.cfg.DataDir, workLeaseMarker), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	corrupt := New(a.cfg, nil, a.queue, "2.0.0", a.log)
	if corrupt.currentRole() != roleStandby || corrupt.workLeaseDurable.Load() {
		t.Fatal("corrupt latch did not fail closed")
	}
}

func TestManagedDiscoveryAndPollingRespectScopeChangesAndStaleResponses(t *testing.T) {
	a := enterpriseTestAgent(t, t.TempDir())
	host := "10.42.0.1"
	bucket, _ := worklease.AddressBucket(host)
	first := managedConfig(1, []int{bucket}, "10.42.0.0/22")
	a.applyRemoteConfig(first)
	if !a.ownsTarget(printeripp.Target{Host: host}) {
		t.Fatal("initial target not owned")
	}
	next := managedConfig(1, []int{bucket}, "10.43.0.0/22")
	a.applyRemoteConfig(next)
	if a.ownsTarget(printeripp.Target{Host: host}) {
		t.Fatal("old network still polled after scope edit")
	}
	a.applyRemoteConfig(first)
	if a.ownsTarget(printeripp.Target{Host: host}) {
		t.Fatal("stale response reverted scope")
	}
	var calls atomic.Int32
	a.dialFn = func(*device) (snmp.Session, error) { calls.Add(1); return nil, errors.New("unexpected dial") }
	d := &device{host: host, serial: "old-network"}
	a.pollCountersFor(context.Background(), []*device{d}, true)
	a.pollSuppliesFor(context.Background(), []*device{d}, true)
	a.pollStatusFor(context.Background(), []*device{d}, true)
	if calls.Load() != 0 {
		t.Fatal("out-of-scope persisted printer was polled")
	}
}

func TestManagedDiscoveryExpiryDoesNotCommitOrEvict(t *testing.T) {
	a := discoveryProgressAgent(t, t.TempDir())
	buckets := make([]int, 256)
	for i := range buckets {
		buckets[i] = i
	}
	remote := managedConfig(1, buckets, "10.0.0.0/24")
	remote.WorkAssignment.LeaseMilliseconds = 1150
	a.applyRemoteConfig(remote)
	a.cfg.Discovery.Concurrency = 1
	a.devices["old"] = &device{host: "10.0.0.1", serial: "old", lastSeenAt: time.Now().Add(-2 * knownPrinterRetention)}
	var once sync.Once
	a.prober = discovery.NewProber(func(cfg snmp.Config) (snmp.Session, error) {
		once.Do(func() { <-cfg.Context.Done() })
		return nil, errors.New("lease ended")
	}, []string{"public"}, nil, time.Second, 0)
	a.runDiscovery(context.Background())
	if a.discoveryCheckpoint.Next != 0 {
		t.Fatal("expired sweep advanced its checkpoint")
	}
	if a.devices["old"] == nil {
		t.Fatal("uncompleted sweep aged out a printer")
	}
	if a.currentRole() != roleStandby {
		t.Fatal("disconnected agent remained runnable after expiry")
	}
}

func TestManagedDiscoveryOnlyProbesOwnedAddresses(t *testing.T) {
	a := discoveryProgressAgent(t, t.TempDir())
	owned, _ := worklease.AddressBucket("10.0.0.1")
	a.applyRemoteConfig(managedConfig(1, []int{owned}, "10.0.0.0/24"))
	var calls atomic.Int32
	a.prober = discovery.NewProber(func(cfg snmp.Config) (snmp.Session, error) {
		bucket, _ := worklease.AddressBucket(cfg.Host)
		if bucket != owned {
			t.Errorf("unowned address probed: %s", cfg.Host)
		}
		if _, ok := cfg.Context.Deadline(); !ok {
			t.Error("probe lacks lease deadline")
		}
		calls.Add(1)
		return nil, errors.New("offline")
	}, []string{"public"}, nil, time.Millisecond, 0)
	a.runDiscovery(context.Background())
	if calls.Load() == 0 || a.discoveryCheckpoint.Next != 10 {
		t.Fatalf("owned discovery calls=%d, checkpoint=%d", calls.Load(), a.discoveryCheckpoint.Next)
	}
}

func TestManagedHandshakeAcknowledgesOnlyAfterOldTransportCleanup(t *testing.T) {
	a := enterpriseTestAgent(t, t.TempDir())
	ctx, done, err := a.beginTargetWork(context.Background(), printeripp.Target{Host: "10.42.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	a.applyRemoteConfig(client.RemoteConfig{Role: roleStandby, CIDRs: []string{"10.42.0.0/22"}, WorkAssignmentRequired: true, ControlRequestedAt: time.Now()})
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("old collection did not receive cancellation")
	}
	if a.heartbeatHealth().WorkAssignmentReady {
		t.Fatal("server would share work before old transport closed")
	}
	done()
	if !a.heartbeatHealth().WorkAssignmentReady {
		t.Fatal("drained agent did not acknowledge safe handoff")
	}
	if a.currentRole() != roleStandby {
		t.Fatal("handshake itself granted work")
	}
}
