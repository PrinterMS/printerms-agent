package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	"github.com/PrinterMS/printerms-agent/internal/knownprinters"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/google/uuid"
)

func TestEnterpriseThousandPrintersRecoverOfflineAndReplayDurableOutbox(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	a := enterpriseTestAgent(t, dir)
	var recovered atomic.Bool
	installEnterpriseTransports(a, &recovered)
	for i := 0; i < 1000; i++ {
		host := fmt.Sprintf("10.42.%d.%d", i/250, i%250+1)
		d := &device{serial: fmt.Sprintf("ENTERPRISE-%04d", i), host: host, manufacturer: "Example", model: "Enterprise Printer",
			identitySource: discovery.IdentitySourceSNMP, snmpAvailable: true, version: snmp.V2c, community: "public", lastSeenAt: time.Now()}
		if i%5 == 0 {
			d.identitySource, d.snmpAvailable = discovery.IdentitySourceIPP, false
			d.ippTarget = printeripp.Target{Host: host}
		}
		a.devices[deviceKey(d.manufacturer, d.serial)] = d
	}
	started := time.Now()
	var reads sync.WaitGroup
	reads.Add(2)
	go func() { defer reads.Done(); a.pollCounters(ctx) }()
	go func() { defer reads.Done(); a.pollSupplies(ctx) }()
	reads.Wait()
	a.pollStatusFor(ctx, a.snapshotDevices(), true)
	assertEnterpriseReadings(t, a, 900)
	if pending := len(a.pendingCatchupDevices()); pending != 100 {
		t.Fatalf("offline catch-up flags=%d, want 100", pending)
	}
	hints, err := a.knownPrinters.Load()
	if err != nil || len(hints) != 1000 {
		t.Fatalf("durable printer registry: %d, %v", len(hints), err)
	}
	info, err := os.Stat(filepath.Join(dir, "known_printers.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("1,000 mixed printers, 100 offline: initial collection=%s, durable registry=%d bytes", time.Since(started), info.Size())

	before, err := a.queue.PendingBytes(0, math.MaxInt64)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.queue.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := enterpriseTestAgent(t, dir)
	installEnterpriseTransports(restarted, &recovered)
	restarted.restoreKnownDevices()
	if len(restarted.snapshotDevices()) != 1000 || len(restarted.pendingCatchupDevices()) != 100 {
		t.Fatal("restart lost devices or overdue reads")
	}
	after, err := restarted.queue.PendingBytes(0, math.MaxInt64)
	if err != nil || len(after) != len(before) {
		t.Fatalf("restart lost outbox: %d -> %d, %v", len(before), len(after), err)
	}
	for i := range before {
		if before[i].BatchID != after[i].BatchID || string(before[i].Payload) != string(after[i].Payload) {
			t.Fatal("restart changed queued evidence")
		}
	}
	recovered.Store(true)
	started = time.Now()
	restarted.pollStatusFor(ctx, restarted.pendingCatchupDevices(), true)
	assertEnterpriseReadings(t, restarted, 1000)
	if len(restarted.pendingCatchupDevices()) != 0 {
		t.Fatal("recovered printers remain overdue")
	}
	t.Logf("100 recovered printers: catch-up=%s", time.Since(started))
	verifyEnterpriseOutboxReplay(t, restarted)
}

func enterpriseTestAgent(t *testing.T, dir string) *Agent {
	t.Helper()
	a := newTestAgent(t)
	q, err := queue.Open(filepath.Join(dir, "enterprise_outbox.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Close() })
	a.queue = q
	a.newBatchID = uuid.NewString
	a.cfg = &config.Config{DataDir: dir, CIDRs: []string{"10.42.0.0/22"}, SNMP: config.SNMPConfig{Communities: []string{"public"}},
		Intervals: config.Intervals{CountersMinutes: 1440, SuppliesMinutes: 1440, StatusMinutes: 15, HeartbeatMinutes: 5, ReportTime: "10:00"}}
	a.knownPrinters = knownprinters.NewStore(filepath.Join(dir, "known_printers.json"))
	return a
}

func installEnterpriseTransports(a *Agent, recovered *atomic.Bool) {
	indexOf := func(serial string) int { n, _ := strconv.Atoi(strings.TrimPrefix(serial, "ENTERPRISE-")); return n }
	available := func(serial string) bool {
		index := indexOf(serial) % 20
		return recovered.Load() || (index != 0 && index != 3)
	}
	a.dialFn = func(d *device) (snmp.Session, error) {
		if !available(d.serial) {
			return nil, errors.New("printer offline")
		}
		if indexOf(d.serial)%20 == 1 {
			time.Sleep(time.Millisecond)
		}
		return &tierFakeSession{serial: d.serial, printerStatus: 3, lifeCount: int64(10000 + indexOf(d.serial)), tonerLevel: 55}, nil
	}
	a.ippQueryFn = func(ctx context.Context, _, serial string) (printeripp.Snapshot, error) {
		if err := ctx.Err(); err != nil {
			return printeripp.Snapshot{}, err
		}
		if !available(serial) || indexOf(serial)%5 != 0 {
			return printeripp.Snapshot{}, errors.New("IPP unavailable")
		}
		total, pct := int64(10000+indexOf(serial)), int16(55)
		return printeripp.Snapshot{Serial: serial, Counter: &total, State: "idle", ReasonsComplete: true,
			Supplies: []printeripp.Supply{{Name: "Black Toner", Class: "toner", Color: "black", Pct: &pct, Status: "ok"}}}, nil
	}
}

func assertEnterpriseReadings(t *testing.T, a *Agent, want int) {
	t.Helper()
	counts := map[string]map[string]int{proto.KindCounters: {}, proto.KindSupplies: {}, proto.KindStatus: {}}
	for _, b := range queuedBatches(t, a) {
		if err := b.Validate(); err != nil {
			t.Fatalf("invalid fleet batch: %v", err)
		}
		for _, r := range b.Counters {
			counts[proto.KindCounters][r.Device.Serial]++
		}
		for _, r := range b.Supplies {
			counts[proto.KindSupplies][r.Device.Serial]++
		}
		for _, r := range b.Statuses {
			counts[proto.KindStatus][r.Device.Serial]++
		}
	}
	for kind, bySerial := range counts {
		if len(bySerial) != want {
			t.Fatalf("%s: %d distinct printers, want %d", kind, len(bySerial), want)
		}
		for serial, count := range bySerial {
			if count != 1 {
				t.Fatalf("%s/%s produced %d readings", kind, serial, count)
			}
		}
	}
}

func verifyEnterpriseOutboxReplay(t *testing.T, a *Agent) {
	t.Helper()
	items, err := a.queue.PendingBytes(0, math.MaxInt64)
	if err != nil {
		t.Fatal(err)
	}
	var online atomic.Bool
	var attempts atomic.Int32
	var mu sync.Mutex
	accepted := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !online.Load() {
			http.Error(w, "WAN unavailable", http.StatusServiceUnavailable)
			return
		}
		var batch proto.TelemetryBatch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		raw, _ := json.Marshal(batch)
		mu.Lock()
		if old, ok := accepted[batch.BatchID]; ok && old != string(raw) {
			t.Error("replay changed content")
		}
		accepted[batch.BatchID] = string(raw)
		mu.Unlock()
		if attempts.Add(1) == 1 {
			http.Error(w, "ACK lost after commit", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	a.client = client.New(srv.URL, "test", client.WithToken("device-token"))
	if _, failed, _ := a.drain(context.Background()); !failed {
		t.Fatal("WAN outage was acknowledged")
	}
	remaining, _ := a.queue.PendingBytes(0, math.MaxInt64)
	if len(remaining) != len(items) {
		t.Fatal("outage discarded data")
	}
	online.Store(true)
	if _, failed, _ := a.drain(context.Background()); !failed {
		t.Fatal("lost ACK was not retried")
	}
	for pass := 0; pass < 100; pass++ {
		if _, failed, _ := a.drain(context.Background()); failed {
			t.Fatal("recovery drain failed")
		}
		stats, err := a.queue.Stats()
		if err != nil {
			t.Fatal(err)
		}
		if stats.PendingBatches == 0 {
			break
		}
	}
	stats, err := a.queue.Stats()
	if err != nil || stats.TotalBatches() != 0 {
		t.Fatalf("outbox not drained: %+v %v", stats, err)
	}
	if len(accepted) != len(items) || int(attempts.Load()) != len(items)+1 {
		t.Fatalf("replay lost or duplicated logical batches: accepted=%d expected=%d attempts=%d", len(accepted), len(items), attempts.Load())
	}
}
