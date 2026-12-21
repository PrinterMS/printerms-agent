package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func TestSendHeartbeatAppliesConfigFromResponse(t *testing.T) {
	var heartbeats int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dca/telemetry" {
			t.Errorf("unexpected request path %s (check-in must be a single telemetry POST)", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		heartbeats++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":             "ok",
			"cidrs":              []string{"10.9.8.0/24"},
			"intervals":          map[string]int{"status_minutes": 30},
			"billing_anchor_day": 15,
			"role":               "standby",
			"accept_gzip":        true,
		})
	}))
	defer srv.Close()

	a := newTestAgent(t)
	a.client = client.New(srv.URL, "test", client.WithToken("device-token"))

	a.sendHeartbeat(context.Background())

	if heartbeats != 1 {
		t.Fatalf("check-in made %d requests, want exactly 1", heartbeats)
	}
	if !a.remoteConfigSeen.Load() {
		t.Fatal("a successful heartbeat exchange must mark the remote config as seen (discovery skips its fallback fetch)")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.remoteCIDRs) != 1 || a.remoteCIDRs[0] != "10.9.8.0/24" {
		t.Fatalf("remote CIDRs not applied from heartbeat response: %v", a.remoteCIDRs)
	}
	if a.remoteIntervals.StatusMinutes != 30 {
		t.Fatalf("remote intervals not applied from heartbeat response: %+v", a.remoteIntervals)
	}
	if a.anchorDay != 15 {
		t.Fatalf("billing anchor day not applied: %d, want 15", a.anchorDay)
	}
	if a.role != "standby" {
		t.Fatalf("role not applied: %q, want standby", a.role)
	}
}

func TestSendHeartbeatFailureKeepsConfigUntouched(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	a := newTestAgent(t)
	a.client = client.New(srv.URL, "test", client.WithToken("device-token"))
	a.role = "active"

	a.sendHeartbeat(context.Background())

	if a.remoteConfigSeen.Load() {
		t.Fatal("a failed heartbeat must not mark the remote config as seen")
	}
	if a.currentRole() != roleActive {
		t.Fatalf("role changed on a failed heartbeat: %q", a.currentRole())
	}
}

func TestInitialHeartbeatRetriesTransientFailureBeforeSetupDeadline(t *testing.T) {
	var heartbeats int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		heartbeats++
		if heartbeats == 1 {
			http.Error(w, "transient", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}
	a.client = client.New(srv.URL, "test", client.WithToken("device-token"))
	a.sendInitialHeartbeat(context.Background(), func(context.Context, time.Duration) bool { return true })

	if heartbeats != 2 {
		t.Fatalf("initial heartbeat calls = %d, want one retry after the transient failure", heartbeats)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.DataDir, "last_authenticated_heartbeat")); err != nil {
		t.Fatalf("successful retry did not write the Setup health proof: %v", err)
	}
}

func TestHeartbeatHealthReportsDevicesAndDurableQueue(t *testing.T) {
	a := newTestAgent(t)
	a.devices["printer-1"] = &device{}
	a.enqueue(proto.TelemetryBatch{
		BatchID: "queued-counter", Kind: proto.KindCounters,
		Counters: []proto.CounterReading{{Device: proto.DeviceRef{Serial: "SERIAL-1"}, CapturedAt: time.Now()}},
	})
	a.enqueue(proto.TelemetryBatch{
		BatchID: "rejected-status", Kind: proto.KindStatus,
		Statuses: []proto.DeviceStatus{{Device: proto.DeviceRef{Serial: "SERIAL-1"}, CapturedAt: time.Now()}},
	})
	if err := a.queue.DeadLetter("rejected-status"); err != nil {
		t.Fatalf("dead-letter status: %v", err)
	}

	health := a.heartbeatHealth()
	if health.DeviceCount == nil || *health.DeviceCount != 1 {
		t.Fatalf("device count = %v, want 1", health.DeviceCount)
	}
	if health.OutboxPendingBatches == nil || *health.OutboxPendingBatches != 1 {
		t.Fatalf("pending batches = %v, want 1", health.OutboxPendingBatches)
	}
	if health.OutboxDeadLetterBatches == nil || *health.OutboxDeadLetterBatches != 1 {
		t.Fatalf("dead-letter batches = %v, want 1", health.OutboxDeadLetterBatches)
	}
	if health.OutboxStoredBytes == nil || *health.OutboxStoredBytes <= 0 {
		t.Fatalf("stored bytes = %v, want a positive value", health.OutboxStoredBytes)
	}
	if health.OutboxCapacityReached == nil || *health.OutboxCapacityReached {
		t.Fatalf("capacity reached = %v, want false", health.OutboxCapacityReached)
	}
}

// ADR-0067
func TestTelemetryRejectionImmediatelyProbesControl(t *testing.T) {
	var telemetryCalls, configCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/dca/telemetry":
			telemetryCalls++
			http.Error(w, "telemetry disabled", http.StatusUnauthorized)
		case "/api/v1/dca/config":
			configCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"role": "standby"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	a := newTestAgent(t)
	a.client = client.New(srv.URL, "test", client.WithToken("device-token"))
	a.enqueue(proto.TelemetryBatch{
		BatchID: "queued-status",
		Kind:    proto.KindStatus,
		Statuses: []proto.DeviceStatus{{
			Device: proto.DeviceRef{Serial: "SERIAL-1"}, CapturedAt: time.Now(),
		}},
	})

	if _, failed, _ := a.drain(context.Background()); !failed {
		t.Fatal("unauthorized telemetry must stop the drain and enter backoff")
	}
	if telemetryCalls != 1 || configCalls != 1 {
		t.Fatalf("first rejection made telemetry=%d config=%d requests, want 1 and 1", telemetryCalls, configCalls)
	}
	if a.currentRole() != roleStandby {
		t.Fatalf("control response was not handled; role = %q, want standby", a.currentRole())
	}
	if !a.unauthorized.Load() {
		t.Fatal("telemetry rejection must pause low-value enqueueing")
	}

	if _, failed, _ := a.drain(context.Background()); !failed {
		t.Fatal("second unauthorized telemetry pass must still back off")
	}
	if telemetryCalls != 2 || configCalls != 1 {
		t.Fatalf("second rejection made telemetry=%d config=%d requests, want 2 and 1", telemetryCalls, configCalls)
	}
}
