package agent

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const (
	scopeLockGrace   = 5 * time.Second
	scopeLockRunTime = time.Second
	scopeLockDevices = 20
)

// ADR-0073
func completesWithin(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(scopeLockGrace):
		t.Fatalf("%s did not finish within %s (lock cycle?)", what, scopeLockGrace)
	}
}

type lockPrinter struct {
	walkFakeSession
}

func (p *lockPrinter) Get(oids []string) ([]snmp.PDU, error) {
	var out []snmp.PDU
	for _, oid := range oids {
		switch oid {
		case snmp.OIDSysObjectID:
			out = append(out, snmp.StrPDU(oid, "1.3.6.1.4.1.367.1.1"))
		case snmp.OIDSysDescr:
			out = append(out, snmp.StrPDU(oid, "RICOH IM C3000"))
		case snmp.OIDPrtGeneralSerialNumber:
			out = append(out, snmp.StrPDU(oid, p.serial))
		case snmp.OIDPrtMarkerLifeCount:
			out = append(out, snmp.IntPDU(oid, 4321))
		case snmp.OIDPrtMarkerCounterUnit:
			out = append(out, snmp.IntPDU(oid, 7))
		case snmp.OIDHrPrinterStatus:
			out = append(out, snmp.IntPDU(oid, 3))
		}
	}
	return out, nil
}

func lockMIB(serial string) map[string]snmp.PDU {
	mib := printerMIB()
	mib["1.3.6.1.2.1.43.5.1.1.17.1"] = snmp.StrPDU("1.3.6.1.2.1.43.5.1.1.17.1", serial)
	return mib
}

func lockSerial(n int) string { return fmt.Sprintf("LOCK-%02d", n) }

func lockHost(n int) string { return fmt.Sprintf("192.168.1.%d", n) }

func lockTestAgent(t *testing.T) *Agent {
	t.Helper()
	a := discoveryProgressAgent(t, t.TempDir())
	t.Cleanup(a.primeWG.Wait)
	a.cfg.CIDRs = []string{"192.168.1.0/24"}
	a.cfg.Discovery = config.DiscoveryConfig{Concurrency: 8, MaxHosts: 254}
	a.cfg.Support.DeviceWalks = config.DeviceWalksEnabled
	a.baselines = map[string]resetstate.Baseline{}
	var batches atomic.Int64
	a.newBatchID = func() string { return fmt.Sprintf("lock-batch-%d", batches.Add(1)) }
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/24"}})

	for n := 1; n <= scopeLockDevices; n++ {
		addLockDevice(a, n)
	}
	a.dialFn = func(d *device) (snmp.Session, error) {
		time.Sleep(50 * time.Millisecond)
		return &lockPrinter{walkFakeSession{serial: d.serial, status: 3, mib: lockMIB(d.serial)}}, nil
	}
	a.prober = discovery.NewProber(func(cfg snmp.Config) (snmp.Session, error) {
		n, err := strconv.Atoi(cfg.Host[strings.LastIndex(cfg.Host, ".")+1:])
		if err != nil || n < 1 || n > scopeLockDevices {
			return nil, errors.New("offline")
		}
		return &lockPrinter{walkFakeSession{serial: lockSerial(n), status: 3, mib: lockMIB(lockSerial(n))}}, nil
	}, []string{"public"}, nil, time.Second, 0)
	return a
}

func addLockDevice(a *Agent, n int) {
	d := &device{
		serial: lockSerial(n), host: lockHost(n), manufacturer: "Ricoh", model: "IM C3000",
		identitySource: discovery.IdentitySourceSNMP, snmpAvailable: true, version: snmp.V2c, community: "public",
		sysObjectID: "1.3.6.1.4.1.367.1.1",
	}
	a.devices[deviceKey(d.manufacturer, d.serial)] = d
}

func loopUntil(deadline time.Time, wg *sync.WaitGroup, fn func()) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		for time.Now().Before(deadline) {
			fn()
		}
	}()
}

func startScopeLoad(a *Agent) *sync.WaitGroup {
	var wg sync.WaitGroup
	deadline := time.Now().Add(scopeLockRunTime)
	ctx := context.Background()
	loopUntil(deadline, &wg, func() { a.pollCountersFor(ctx, a.snapshotDevices(), true) })
	loopUntil(deadline, &wg, func() { a.attemptDiscovery(ctx) })
	scopes := [][]string{{"192.168.1.0/24"}, {"192.168.1.0/28"}}
	flip := 0
	loopUntil(deadline, &wg, func() {
		a.applyRemoteConfig(client.RemoteConfig{CIDRs: scopes[flip%2]})
		flip++
		time.Sleep(5 * time.Millisecond)
	})
	return &wg
}

// ADR-0073
func TestCounterPollConcurrentWithDiscoveryMergeAndScopeChangeCompletes(t *testing.T) {
	a := lockTestAgent(t)
	completesWithin(t, "poll, discovery merge and scope change", func() { startScopeLoad(a).Wait() })
}

// ADR-0073
func TestScopeChangePrunesAndReturns(t *testing.T) {
	a := lockTestAgent(t)
	var wg sync.WaitGroup
	loopUntil(time.Now().Add(300*time.Millisecond), &wg, func() { a.pollCountersFor(context.Background(), a.snapshotDevices(), true) })
	time.Sleep(60 * time.Millisecond)

	completesWithin(t, "applyRemoteConfig with a narrowed scope", func() {
		a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/28"}})
	})
	completesWithin(t, "polls in flight", wg.Wait)

	devices := a.snapshotDevices()
	if len(devices) != scopeLockDevices-5 {
		t.Fatalf("registry holds %d printers after the scope change, want %d", len(devices), scopeLockDevices-5)
	}
	for _, d := range devices {
		if d.host == lockHost(16) || d.host == lockHost(20) {
			t.Errorf("printer %s outside the new scope is still registered", d.host)
		}
	}
}

// ADR-0073
func TestHeartbeatHealthReturnsDuringADiscoveryMerge(t *testing.T) {
	a := lockTestAgent(t)
	completesWithin(t, "heartbeatHealth during a merge", func() {
		wg := startScopeLoad(a)
		loopUntil(time.Now().Add(scopeLockRunTime), wg, func() {
			if health := a.heartbeatHealth(); health == nil {
				t.Error("heartbeatHealth() = nil")
			}
			time.Sleep(time.Millisecond)
		})
		wg.Wait()
	})
}

// ADR-0073
func TestDeviceWalkConcurrentWithScopeChangeAndMergeCompletes(t *testing.T) {
	a := lockTestAgent(t)
	request := client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: lockSerial(5), Manufacturer: "Ricoh"}
	completesWithin(t, "walk, scope change and discovery merge", func() {
		wg := startScopeLoad(a)
		loopUntil(time.Now().Add(scopeLockRunTime), wg, func() {
			switch _, reason := a.performDeviceWalk(context.Background(), request); reason {
			case "", "rejected_scope", walkFailNothingCollected, walkFailNotOwner, walkFailSNMPUnreachable, walkFailWalkFailed:
			default:
				t.Errorf("walk reason = %q, want a walk, a cancelled walk or rejected_scope", reason)
			}
		})
		wg.Wait()
	})

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/24"}})
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/28"}})
	moved := client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: lockSerial(18), Manufacturer: "Ricoh"}
	completesWithin(t, "settled walks", func() {
		if _, reason := a.performDeviceWalk(context.Background(), request); reason != "" {
			t.Errorf("walk inside the scope: reason = %q, want a walk", reason)
		}
		if _, reason := a.performDeviceWalk(context.Background(), moved); reason != walkFailDeviceNotFound {
			t.Errorf("walk for a pruned printer: reason = %q, want %s", reason, walkFailDeviceNotFound)
		}
	})
	a.mu.Lock()
	addLockDevice(a, 18)
	a.mu.Unlock()
	completesWithin(t, "walk outside the scope", func() {
		if _, reason := a.performDeviceWalk(context.Background(), moved); reason != "rejected_scope" {
			t.Errorf("walk outside the scope: reason = %q, want rejected_scope", reason)
		}
	})
}

// ADR-0073
func TestScopeReadersTakeNoAgentLevelLock(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")
	usb, err := printeripp.NewIPPUSBTarget("127.0.0.1", 60042, "/ipp/print", "USB-1", "1234&abcd")
	if err != nil {
		t.Fatalf("NewIPPUSBTarget() error = %v", err)
	}
	d := addScopeTestDevice(a, "LOCKED-READER", "192.168.1.20")

	a.mu.Lock()
	a.remoteApplyMu.Lock()
	a.roleGateMu.Lock()
	a.knownStateMu.Lock()
	d.ioMu.Lock()
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		d.ioMu.Unlock()
		a.knownStateMu.Unlock()
		a.roleGateMu.Unlock()
		a.remoteApplyMu.Unlock()
		a.mu.Unlock()
	}
	defer release()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, host := range []string{"192.168.1.9", "8.8.8.8", "127.0.0.1"} {
			a.inEffectiveScope(host)
		}
		if got := a.effectiveCIDRs(); len(got) != 1 {
			t.Errorf("effectiveCIDRs() = %v", got)
		}
		a.ownsTarget(printeripp.Target{Host: "192.168.1.9"})
		a.ownsTarget(printeripp.Target{Host: "8.8.8.8"})
		a.ownsTarget(usb)
		for _, target := range []printeripp.Target{{Host: "192.168.1.9"}, {Host: "8.8.8.8"}, usb} {
			if _, cancel, err := a.beginTargetWork(context.Background(), target); err == nil {
				cancel()
			}
		}
		if _, cancel, err := a.beginDeviceWork(context.Background(), d); err == nil {
			cancel()
		}
	}()
	select {
	case <-done:
	case <-time.After(scopeLockGrace):
		release()
		<-done
		t.Fatal("a scope reader blocked on an agent-level lock (a.mu, remoteApplyMu, roleGateMu or knownStateMu)")
	}
}
