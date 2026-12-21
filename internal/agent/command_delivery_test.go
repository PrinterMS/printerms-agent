package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/commanddelivery"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func TestCommandDeliveryDefersStartupAndResumesOnlyUnfinishedCommands(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}
	delivery := commanddelivery.Delivery{ID: "0123456789abcdef0123456789abcdef", Commands: []string{"poll_counters", "poll_status"}}
	a.receiveCommandDelivery(context.Background(), client.RemoteConfig{CommandDelivery: &delivery, ControlRequestedAt: time.Now()})
	if a.commandRunning.Load() || a.heartbeatHealth().CommandDeliveryAck != "" {
		t.Fatal("startup command executed or acknowledged before registry restore")
	}
	var attempted []string
	a.processCommandDelivery(context.Background(), func(_ context.Context, cmd string) bool {
		attempted = append(attempted, cmd)
		return cmd != "poll_status"
	})
	if !slices.Equal(attempted, delivery.Commands) || a.heartbeatHealth().CommandDeliveryAck != "" {
		t.Fatal("interrupted batch acknowledged")
	}
	restarted := newTestAgent(t)
	restarted.cfg = &config.Config{DataDir: a.cfg.DataDir}
	attempted = nil
	restarted.processCommandDelivery(context.Background(), func(_ context.Context, cmd string) bool { attempted = append(attempted, cmd); return true })
	if !slices.Equal(attempted, []string{"poll_status"}) || restarted.heartbeatHealth().CommandDeliveryAck != delivery.ID {
		t.Fatalf("restart failed: %v %+v", attempted, restarted.heartbeatHealth())
	}
	if ack := commanddelivery.New(filepath.Join(a.cfg.DataDir, "command_delivery.json")).Ack(); ack != delivery.ID {
		t.Fatal("completion was not durable")
	}
}

func TestCommandDeliveryRejectsOutOfOrderResponsesAndCancelledExecution(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}
	now := time.Now()
	newer := commanddelivery.Delivery{ID: "1123456789abcdef0123456789abcdef", Commands: []string{"poll_status"}}
	older := commanddelivery.Delivery{ID: "0123456789abcdef0123456789abcdef", Commands: []string{"sweep"}}
	a.receiveCommandDelivery(context.Background(), client.RemoteConfig{CommandDelivery: &newer, ControlRequestedAt: now})
	a.receiveCommandDelivery(context.Background(), client.RemoteConfig{CommandDelivery: &older, ControlRequestedAt: now.Add(-time.Second)})
	id, commands, err := a.deliveryInbox().Pending()
	if err != nil || id != newer.ID || !slices.Equal(commands, newer.Commands) {
		t.Fatalf("stale response replaced work: %s %v %v", id, commands, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.processCommandDelivery(ctx, func(context.Context, string) bool { t.Fatal("cancelled execution ran"); return true })
	if a.deliveryInbox().Ack() != "" {
		t.Fatal("cancelled delivery acknowledged")
	}
}

func TestDeliveredSweepDoesNotAcknowledgeSkippedConcurrentDiscovery(t *testing.T) {
	a := newTestAgent(t)
	a.sweeping.Store(true)
	if a.executeDeliveredCommand(context.Background(), "sweep") {
		t.Fatal("skipped sweep acknowledged")
	}
	a.sweeping.Store(false)
	a.role = roleStandby
	if a.executeDeliveredCommand(context.Background(), "poll_status") {
		t.Fatal("standby acknowledged unperformed work")
	}
}

func TestCommandDeliveryHeartbeatRetriesLostResponseAndReportsDurableAck(t *testing.T) {
	delivery := commanddelivery.Delivery{ID: "0123456789abcdef0123456789abcdef", Commands: []string{"poll_status"}}
	var requests atomic.Int32
	var acknowledged atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch proto.TelemetryBatch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
			return
		}
		if batch.Health == nil || batch.Health.CommandDeliveryProtocol != 1 {
			t.Error("receipt capability not advertised")
			return
		}
		if requests.Add(1) == 1 {
			w.Header().Set("Content-Length", "200")
			_, _ = w.Write([]byte(`{"command_delivery":`))
			return
		}
		if batch.Health.CommandDeliveryAck == delivery.ID {
			acknowledged.Store(true)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(client.RemoteConfig{CommandDelivery: &delivery})
	}))
	defer server.Close()
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}
	a.client = client.New(server.URL, "test", client.WithToken("device-token"))
	a.sendHeartbeat(context.Background())
	if acknowledged.Load() || a.deliveryInbox().Ack() != "" {
		t.Fatal("lost response acknowledged")
	}
	a.sendHeartbeat(context.Background())
	id, pending, err := a.deliveryInbox().Pending()
	if err != nil || id != delivery.ID || !slices.Equal(pending, delivery.Commands) {
		t.Fatalf("redelivery not persisted: %s %v %v", id, pending, err)
	}
	a.processCommandDelivery(context.Background(), func(context.Context, string) bool { return true })
	a.sendHeartbeat(context.Background())
	if !acknowledged.Load() || requests.Load() != 3 {
		t.Fatalf("durable completion was not reported: acknowledged=%v requests=%d", acknowledged.Load(), requests.Load())
	}
}
