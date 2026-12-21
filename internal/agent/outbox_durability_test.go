package agent

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
)

func TestDrainPreservesPermanentlyRejectedBatchInDeadLetterStore(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unsupported contract", http.StatusUnprocessableEntity)
	}))
	defer server.Close()

	agent := newTestAgent(t)
	agent.client = client.New(server.URL, "test", client.WithHTTPClient(server.Client()), client.WithToken("token"))
	agent.enqueue(proto.TelemetryBatch{
		BatchID: "rejected-counter", Kind: proto.KindCounters,
		Counters: []proto.CounterReading{{Device: proto.DeviceRef{Serial: "SERIAL-1"}, CapturedAt: time.Now()}},
	})

	if _, failed, _ := agent.drain(context.Background()); failed {
		t.Fatal("a permanent rejection should be isolated without blocking later pending batches")
	}
	if pending, _ := agent.queue.PendingBytes(0, math.MaxInt64); len(pending) != 0 {
		t.Fatalf("rejected batch remained in upload path: %+v", pending)
	}
	if stats, err := agent.queue.Stats(); err != nil || stats.DeadLetterBatches != 1 {
		t.Fatalf("dead-letter stats = %+v, %v", stats, err)
	}
	if _, err := agent.queue.RequeueDeadLetters(0); err != nil {
		t.Fatal(err)
	}
	deadLetters, err := agent.queue.PendingBytes(0, math.MaxInt64)
	if err != nil || len(deadLetters) != 1 || deadLetters[0].BatchID != "rejected-counter" {
		t.Fatalf("dead letters = %+v, %v", deadLetters, err)
	}
	var preserved proto.TelemetryBatch
	if err := json.Unmarshal(deadLetters[0].Payload, &preserved); err != nil || preserved.BatchID != "rejected-counter" {
		t.Fatalf("preserved payload = %+v, %v", preserved, err)
	}
}

func TestDrainPreservesCorruptPayloadInDeadLetterStore(t *testing.T) {
	agent := newTestAgent(t)
	if err := agent.queue.EnqueueMany([]queue.Item{{BatchID: "corrupt", Payload: []byte("{")}}, queue.Limits{}); err != nil {
		t.Fatalf("seed corrupt payload: %v", err)
	}

	if _, failed, _ := agent.drain(context.Background()); failed {
		t.Fatal("a corrupt payload should be isolated without blocking later pending batches")
	}
	if stats, err := agent.queue.Stats(); err != nil || stats.DeadLetterBatches != 1 {
		t.Fatalf("dead-letter stats = %+v, %v", stats, err)
	}
	if _, err := agent.queue.RequeueDeadLetters(0); err != nil {
		t.Fatal(err)
	}
	deadLetters, err := agent.queue.PendingBytes(0, math.MaxInt64)
	if err != nil || len(deadLetters) != 1 || string(deadLetters[0].Payload) != "{" {
		t.Fatalf("corrupt dead letter = %+v, %v", deadLetters, err)
	}
}

func TestDrainRetainsAcceptedBatchWhenLocalAckFails(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	agent := newTestAgent(t)
	agent.client = client.New(server.URL, "test", client.WithHTTPClient(server.Client()), client.WithToken("token"))
	agent.enqueue(proto.TelemetryBatch{
		BatchID: "accepted-counter", Kind: proto.KindCounters,
		Counters: []proto.CounterReading{{Device: proto.DeviceRef{Serial: "SERIAL-1"}, CapturedAt: time.Now()}},
	})
	ackAttempts := 0
	agent.ackQueueItem = func(batchIDs []string) error {
		ackAttempts++
		if ackAttempts == 1 {
			return errors.New("simulated disk failure")
		}
		return agent.queue.AckMany(batchIDs)
	}

	if _, failed, _ := agent.drain(context.Background()); !failed {
		t.Fatal("local ACK failure must stop the pass and enter retry backoff")
	}
	if pending, _ := agent.queue.PendingBytes(0, math.MaxInt64); len(pending) != 1 {
		t.Fatalf("accepted batch was lost after local ACK failure: %+v", pending)
	}
	if stats, _ := agent.queue.Stats(); stats.DeadLetterBatches != 0 {
		t.Fatalf("local storage failure must not dead-letter accepted telemetry: %+v", stats)
	}
	if _, failed, _ := agent.drain(context.Background()); failed {
		t.Fatal("idempotent replay should ACK locally once storage recovers")
	}
	if pending, _ := agent.queue.PendingBytes(0, math.MaxInt64); len(pending) != 0 {
		t.Fatalf("batch remained pending after successful replay ACK: %+v", pending)
	}
	if requests != 2 {
		t.Fatalf("server requests = %d, want original delivery plus one idempotent replay", requests)
	}
}
