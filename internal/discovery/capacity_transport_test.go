package discovery

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type silentDiscoveryFixture struct {
	port     uint16
	open     atomic.Int32
	peak     atomic.Int32
	packets  atomic.Int64
	mu       sync.Mutex
	attempts map[string]int
}

func newSilentDiscoveryFixture(tb testing.TB) *silentDiscoveryFixture {
	tb.Helper()
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	fixture := &silentDiscoveryFixture{port: uint16(sink.LocalAddr().(*net.UDPAddr).Port), attempts: make(map[string]int)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 65536)
		for {
			if _, _, err := sink.ReadFrom(buffer); err != nil {
				return
			}
			fixture.packets.Add(1)
		}
	}()
	tb.Cleanup(func() { _ = sink.Close(); <-done })
	return fixture
}

func (f *silentDiscoveryFixture) dial(cfg snmp.Config) (snmp.Session, error) {
	f.mu.Lock()
	f.attempts[cfg.Host+":"+string(cfg.Version)]++
	f.mu.Unlock()
	cfg.Host, cfg.Port = "127.0.0.1", f.port
	session, err := snmp.Dial(cfg)
	if err != nil {
		return nil, err
	}
	current := f.open.Add(1)
	for peak := f.peak.Load(); current > peak && !f.peak.CompareAndSwap(peak, current); peak = f.peak.Load() {
	}
	return &trackedDiscoverySession{Session: session, release: func() { f.open.Add(-1) }}, nil
}

type trackedDiscoverySession struct {
	snmp.Session
	release func()
}

func (s *trackedDiscoverySession) Close() error {
	defer s.release()
	return s.Session.Close()
}

func capacityHosts() []string {
	hosts := make([]string, 800)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("10.42.%d.%d", i/250, i%250+1)
	}
	return hosts
}

func TestEnterpriseSilentUDPDiscoveryCompletesWithBoundedSessions(t *testing.T) {
	fixture := newSilentDiscoveryFixture(t)
	prober := NewProber(fixture.dial, []string{"public"}, nil, 10*time.Millisecond, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	started := time.Now()
	found := prober.Sweep(ctx, capacityHosts(), 16, 0)
	if ctx.Err() != nil || len(found) != 0 || len(fixture.attempts) != 1600 {
		t.Fatalf("incomplete failure traversal: context=%v found=%d attempts=%d", ctx.Err(), len(found), len(fixture.attempts))
	}
	for target, count := range fixture.attempts {
		if count != 1 {
			t.Fatalf("target %s attempted %d times", target, count)
		}
	}
	if fixture.peak.Load() > 16 || fixture.open.Load() != 0 || fixture.packets.Load() < 1600 {
		t.Fatalf("transport bounds: peak=%d open=%d packets=%d", fixture.peak.Load(), fixture.open.Load(), fixture.packets.Load())
	}
	t.Logf("800 silent destinations: duration=%s sessions_peak=%d packets=%d", time.Since(started), fixture.peak.Load(), fixture.packets.Load())
}

func TestEnterpriseSilentUDPDiscoveryCancellationReleasesSessions(t *testing.T) {
	fixture := newSilentDiscoveryFixture(t)
	prober := NewProber(fixture.dial, []string{"public"}, nil, 30*time.Second, 3)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan []Identity, 1)
	go func() { done <- prober.Sweep(ctx, capacityHosts(), 16, 0) }()
	deadline := time.Now().Add(3 * time.Second)
	for fixture.open.Load() < 16 || fixture.packets.Load() < 16 {
		if time.Now().After(deadline) {
			t.Fatal("could not saturate production UDP transport")
		}
		time.Sleep(time.Millisecond)
	}
	started := time.Now()
	cancel()
	select {
	case found := <-done:
		if len(found) != 0 || fixture.open.Load() != 0 || fixture.peak.Load() > 16 {
			t.Fatalf("cancelled sweep leaked state: found=%d open=%d peak=%d", len(found), fixture.open.Load(), fixture.peak.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation waited for the 30-second timeout/retries")
	}
	t.Logf("800 queued destinations, 16 live UDP sessions: cancel-to-drain=%s", time.Since(started))
}

func BenchmarkEnterpriseSilentUDPDiscovery(b *testing.B) {
	fixture := newSilentDiscoveryFixture(b)
	prober := NewProber(fixture.dial, []string{"public"}, nil, 2*time.Second, 1)
	hosts := capacityHosts()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if found := prober.Sweep(context.Background(), hosts, 16, 50*time.Millisecond); len(found) != 0 {
			b.Fatal("silent targets produced printer identities")
		}
	}
	b.StopTimer()
	if fixture.open.Load() != 0 || fixture.peak.Load() > 16 {
		b.Fatal("session limit exceeded or sessions leaked")
	}
	b.ReportMetric(float64(fixture.peak.Load()), "peak_sessions")
	b.ReportMetric(float64(fixture.packets.Load())/float64(b.N), "packets/op")
}
