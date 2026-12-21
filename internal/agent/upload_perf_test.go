package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestDrainSendsStoredBytesAndAcksThePageOnce(t *testing.T) {
	var mu sync.Mutex
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	agent := newTestAgent(t)
	agent.client = client.New(server.URL, "test", client.WithHTTPClient(server.Client()), client.WithToken("token"))
	for _, id := range []string{"batch-a", "batch-b", "batch-c"} {
		agent.enqueue(proto.TelemetryBatch{BatchID: id, Kind: proto.KindCounters,
			Counters: []proto.CounterReading{{Device: proto.DeviceRef{Serial: "SERIAL-" + id}, CapturedAt: time.Now()}}})
	}
	stored, err := agent.queue.PendingBytes(0, math.MaxInt64)
	if err != nil || len(stored) != 3 {
		t.Fatalf("queued = %d, %v", len(stored), err)
	}
	var ackCalls [][]string
	agent.ackQueueItem = func(ids []string) error {
		ackCalls = append(ackCalls, append([]string(nil), ids...))
		return agent.queue.AckMany(ids)
	}

	if _, failed, more := agent.drain(context.Background()); failed || more {
		t.Fatalf("drain failed=%v more=%v", failed, more)
	}
	if len(bodies) != 3 {
		t.Fatalf("requests = %d, want 3", len(bodies))
	}
	for i := range stored {
		if !bytes.Equal(bodies[i], stored[i].Payload) {
			t.Fatalf("wire body %d differs from the stored payload:\n%s\n%s", i, bodies[i], stored[i].Payload)
		}
	}
	if len(ackCalls) != 1 || len(ackCalls[0]) != 3 {
		t.Fatalf("ack calls = %v, want one call with all three batches", ackCalls)
	}
}

func TestDrainAcksAcceptedBatchesBeforeATransientStop(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	agent := newTestAgent(t)
	agent.client = client.New(server.URL, "test", client.WithHTTPClient(server.Client()), client.WithToken("token"))
	for _, id := range []string{"batch-a", "batch-b"} {
		agent.enqueue(proto.TelemetryBatch{BatchID: id, Kind: proto.KindCounters,
			Counters: []proto.CounterReading{{Device: proto.DeviceRef{Serial: "SERIAL-" + id}, CapturedAt: time.Now()}}})
	}
	if _, failed, _ := agent.drain(context.Background()); !failed {
		t.Fatal("a 503 must stop the pass")
	}
	pending, _ := agent.queue.PendingBytes(0, math.MaxInt64)
	if len(pending) != 1 || pending[0].BatchID != "batch-b" {
		t.Fatalf("pending after transient stop = %+v, want only batch-b", pending)
	}
}

func TestDrainReportsMoreWhenThePageIsCutByBytes(t *testing.T) {
	agent := newTestAgent(t)
	var page []queue.Item
	for i := 0; i < 7; i++ {
		page = append(page, queue.Item{BatchID: fmt.Sprint(i), Payload: make([]byte, 2<<20)})
	}
	if !agent.pageWasCut(page) {
		t.Fatal("a page near the byte cap must report more")
	}
	if agent.pageWasCut(page[:1]) {
		t.Fatal("a small short page must not report more")
	}
}

func TestReportLocationCachesAndWarnsOncePerInvalidZone(t *testing.T) {
	var logs bytes.Buffer
	agent := newTestAgent(t)
	agent.log = slog.New(slog.NewTextHandler(&logs, nil))
	agent.remoteIntervals.Timezone = "Not/AZone-" + t.Name()
	for i := 0; i < 3; i++ {
		if got := agent.effectiveReportLocation(); got != time.Local {
			t.Fatalf("invalid zone location = %v", got)
		}
	}
	if n := bytes.Count(logs.Bytes(), []byte("invalid remote report timezone")); n != 1 {
		t.Fatalf("warnings = %d, want 1", n)
	}
	agent.remoteIntervals.Timezone = "Europe/Budapest"
	first := agent.effectiveReportLocation()
	if first.String() != "Europe/Budapest" || agent.effectiveReportLocation() != first {
		t.Fatalf("cached location = %v", first)
	}
}

func TestUnhintableDeviceDoesNotBlockAnchorMonth(t *testing.T) {
	a, _ := newAnchorTestAgent(t)
	unhintable := anchorTestDevice("", "192.168.1.42")
	a.devices["no-serial"] = unhintable
	a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("printer is off") }
	a.checkAnchor(context.Background())
	month, err := a.cfg.LoadAnchorMonth()
	if err != nil || month == "" {
		t.Fatalf("anchor month = %q, %v; an unhintable device must not block it", month, err)
	}
}

func TestAnchorRetryPollsEveryDevice(t *testing.T) {
	a, offline := newAnchorTestAgent(t)
	captured := anchorTestDevice("ANCHOR-CAPTURED", "192.168.1.43")
	a.devices[deviceKey(captured.manufacturer, captured.serial)] = captured
	var mu sync.Mutex
	dials := map[string]int{}
	a.dialFn = func(d *device) (snmp.Session, error) {
		mu.Lock()
		dials[d.serial]++
		mu.Unlock()
		return nil, errors.New("printer is off")
	}
	a.checkAnchor(context.Background())
	if dials[captured.serial] == 0 || dials[offline.serial] == 0 {
		t.Fatalf("first attempt must poll the whole fleet: %v", dials)
	}

	if err := os.Remove(a.cfg.AnchorStatePath()); err != nil {
		t.Fatal(err)
	}
	captured.stateMu.Lock()
	captured.counterCatchupPending, captured.supplyCatchupPending = false, false
	captured.stateMu.Unlock()
	mu.Lock()
	dials = map[string]int{}
	mu.Unlock()
	a.checkAnchor(context.Background())
	if dials[captured.serial] == 0 || dials[offline.serial] == 0 {
		t.Fatalf("retry dials = %v, want the whole fleet", dials)
	}
}

func TestFingerprintsAreHashed(t *testing.T) {
	got := fingerprintCounters(proto.CounterReading{Device: proto.DeviceRef{Serial: "S1"}})
	if len(got) != 64 {
		t.Fatalf("fingerprint %q is not a hex SHA-256", got)
	}
	if got == fingerprintCounters(proto.CounterReading{Device: proto.DeviceRef{Serial: "S2"}}) {
		t.Fatal("different readings share a fingerprint")
	}
}
