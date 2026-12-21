package agent

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestDiscoveryHealthInterruptedAndResumedTraversal(t *testing.T) {
	a := discoveryProgressAgent(t, t.TempDir())
	a.cfg.CIDRs = []string{"10.0.0.0/30"}
	a.cfg.Discovery.MaxHosts = 1
	if state := a.heartbeatHealth().DiscoveryState; state != "pending" {
		t.Fatal(state)
	}
	started := make(chan struct{})
	var once sync.Once
	a.prober = discovery.NewProber(func(cfg snmp.Config) (snmp.Session, error) {
		once.Do(func() { close(started) })
		<-cfg.Context.Done()
		return nil, errors.New("interrupted")
	}, []string{"public"}, nil, time.Second, 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan bool, 1)
	go func() { done <- a.attemptDiscovery(ctx) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("discovery did not start")
	}
	if state := a.heartbeatHealth().DiscoveryState; state != "running" {
		t.Fatal(state)
	}
	cancel()
	if <-done || a.heartbeatHealth().DiscoveryState != "partial" || a.discoveryCheckpoint.Next != 0 {
		t.Fatal("interrupted traversal claimed completion or skipped work")
	}
	a.prober = discovery.NewProber(func(snmp.Config) (snmp.Session, error) {
		return nil, errors.New("offline")
	}, []string{"public"}, nil, time.Millisecond, 0)
	if !a.attemptDiscovery(context.Background()) || a.heartbeatHealth().DiscoveryState != "partial" {
		t.Fatal("first completed window must remain partial")
	}
	if !a.attemptDiscovery(context.Background()) || a.heartbeatHealth().DiscoveryState != "complete" {
		t.Fatal("last completed window must finish traversal even when printers are offline")
	}
}

func TestDiscoveryHealthInvalidatesOldOwnershipAndRestart(t *testing.T) {
	a := discoveryProgressAgent(t, t.TempDir())
	a.applyRemoteConfig(managedConfig(1, []int{0}, "10.0.0.0/24"))
	window := a.planDiscoveryWindow(a.cfg.CIDRs)
	window.next = 0
	a.finishDiscoveryObservation(window, true)
	if a.discoveryHealthState() != "complete" {
		t.Fatal("live observation missing")
	}
	a.rememberWorkScope([]string{"10.1.0.0/24"})
	if a.discoveryHealthState() != "pending" {
		t.Fatal("old scope completion survived a scope change")
	}
	a.applyRemoteConfig(managedConfig(2, []int{1}, "10.1.0.0/24"))
	if a.discoveryHealthState() != "pending" {
		t.Fatal("old completion survived assignment change")
	}
	a.workGate.Require()
	a.workGate.CancelOperations()
	if a.discoveryHealthState() == "complete" {
		t.Fatal("cancelled ownership still claims completion")
	}
	restarted := discoveryProgressAgent(t, a.cfg.DataDir)
	if restarted.discoveryHealthState() != "pending" {
		t.Fatal("checkpoint was treated as completion evidence after restart")
	}
	restarted.mu.Lock()
	restarted.role = roleStandby
	restarted.mu.Unlock()
	if restarted.discoveryHealthState() != "paused" {
		t.Fatal("standby discovery must be paused")
	}
}
