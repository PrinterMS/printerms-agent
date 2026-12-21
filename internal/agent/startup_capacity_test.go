package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestSlowStartupDiscoveryKeepsHeartbeatsAndOutboxRunning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var heartbeats atomic.Int32
	var uploads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch proto.TelemetryBatch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		if batch.Kind == proto.KindHeartbeat {
			heartbeats.Add(1)
		} else {
			uploads.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","role":"active"}`))
	}))
	defer srv.Close()
	a := discoveryProgressAgent(t, t.TempDir())
	a.cfg.CIDRs = []string{"10.0.0.1"}
	a.cfg.Intervals.HeartbeatMinutes = 0
	a.client = client.New(srv.URL, "test", client.WithToken("device-token"))
	if err := a.cfg.SaveToken("device-token"); err != nil {
		t.Fatal(err)
	}
	probeStarted := make(chan struct{}, 1)
	a.prober = discovery.NewProber(func(snmp.Config) (snmp.Session, error) {
		select {
		case probeStarted <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, errors.New("cancelled slow printer")
	}, []string{"public"}, nil, time.Millisecond, 0)
	if !a.enqueue(proto.TelemetryBatch{BatchID: "restored", Kind: proto.KindCounters, Counters: []proto.CounterReading{{Device: proto.DeviceRef{Serial: "offline-buffer"}, CapturedAt: time.Now()}}}) {
		t.Fatal("could not seed durable outbox")
	}
	finished := make(chan error, 1)
	go func() { finished <- a.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-finished:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("agent did not stop")
		}
	}()
	select {
	case <-probeStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("discovery did not start")
	}
	deadline := time.Now().Add(3 * time.Second)
	for heartbeats.Load() < 2 || uploads.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("startup blocked communications: heartbeats=%d uploads=%d", heartbeats.Load(), uploads.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if a.steadyStateStarted.Load() {
		t.Fatal("discovery fixture was not blocking startup")
	}
}
