package agent

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
)

func TestDrainReportsAFullPage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	agent := newTestAgent(t)
	agent.client = client.New(server.URL, "test", client.WithHTTPClient(server.Client()), client.WithToken("token"))
	for i := 0; i < drainPageSize+1; i++ {
		if err := agent.queue.EnqueueMany([]queue.Item{{BatchID: fmt.Sprintf("corrupt-%03d", i), Payload: []byte("{")}}, queue.Limits{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, failed, more := agent.drain(context.Background()); failed || !more {
		t.Fatalf("full page failed=%v more=%v, want more", failed, more)
	}
	if _, failed, more := agent.drain(context.Background()); failed || more {
		t.Fatalf("last item failed=%v more=%v, want done", failed, more)
	}
	if nextUploadWait(true) != 0 || nextUploadWait(false) != uploadSafetyInterval {
		t.Fatal("wait after a drain is wrong")
	}
}

func TestUploadLoopIsWokenByEnqueue(t *testing.T) {
	var uploads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		uploads.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	agent := newTestAgent(t)
	agent.client = client.New(server.URL, "test", client.WithHTTPClient(server.Client()), client.WithToken("token"))
	batch := func(id string) proto.TelemetryBatch {
		return proto.TelemetryBatch{BatchID: id, Kind: proto.KindCounters,
			Counters: []proto.CounterReading{{Device: proto.DeviceRef{Serial: "SERIAL-" + id}, CapturedAt: time.Now()}}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { agent.uploadLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitFor := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for uploads.Load() < want {
			if time.Now().After(deadline) {
				t.Fatalf("uploads=%d want %d", uploads.Load(), want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	agent.enqueue(batch("first"))
	waitFor(1)
	agent.enqueue(batch("second"))
	waitFor(2)
	deadline := time.Now().Add(5 * time.Second)
	for {
		pending, _ := agent.queue.PendingBytes(0, math.MaxInt64)
		if len(pending) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending after wakes: %d", len(pending))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestResetTimerDropsAStaleFire(t *testing.T) {
	timer := time.NewTimer(0)
	time.Sleep(10 * time.Millisecond)
	resetTimer(timer, time.Hour)
	select {
	case <-timer.C:
		t.Fatal("a fire from before the reset was delivered")
	case <-time.After(20 * time.Millisecond):
	}
}
