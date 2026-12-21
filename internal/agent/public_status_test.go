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
	"github.com/PrinterMS/printerms-agent/internal/publicstatus"
)

func statusAgent(t *testing.T, handler http.HandlerFunc) (*Agent, string) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	a := newTestAgent(t)
	statusPath := filepath.Join(t.TempDir(), "AgentStatus", "status.json")
	a.cfg = &config.Config{DataDir: t.TempDir(), StatusFile: statusPath, Updates: config.UpdateConfig{Mode: config.UpdateModeApproval}}
	a.version = "1.11.0"
	a.client = client.New(server.URL, "test", client.WithToken("device-token"))
	return a, statusPath
}

func heartbeatReply(role string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "role": role})
	}
}

func readPublicStatus(t *testing.T, path string) publicstatus.Status {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read public status: %v", err)
	}
	status, err := publicstatus.Decode(raw)
	if err != nil {
		t.Fatalf("read public status: %v", err)
	}
	return status
}

func TestHeartbeatPublishesTheLocalStatusFile(t *testing.T) {
	a, path := statusAgent(t, heartbeatReply("standby"))
	a.devices["a"] = &device{}
	a.devices["b"] = &device{}

	a.sendHeartbeat(context.Background())

	status := readPublicStatus(t, path)
	if status.Role != publicstatus.RoleStandby {
		t.Fatalf("role = %q, want standby (the role of the heartbeat that was just applied)", status.Role)
	}
	if status.LastHeartbeatAt == nil || status.LastAttemptFailed || status.Unauthorized {
		t.Fatalf("connection = %+v, want a successful heartbeat", status)
	}
	if status.AgentVersion != "1.11.0" || status.UpdateMode != config.UpdateModeApproval || !status.UpdateApproval || status.Printers != 2 {
		t.Fatalf("status = %+v", status)
	}
}

func TestFailedHeartbeatKeepsTheLastSuccessfulTime(t *testing.T) {
	fail := false
	a, path := statusAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		heartbeatReply("active")(w, r)
	})
	a.sendHeartbeat(context.Background())
	succeeded := readPublicStatus(t, path).LastHeartbeatAt

	fail = true
	a.sendHeartbeat(context.Background())

	status := readPublicStatus(t, path)
	if !status.LastAttemptFailed || status.Unauthorized {
		t.Fatalf("status = %+v, want a failed, still authorized attempt", status)
	}
	if succeeded == nil || status.LastHeartbeatAt == nil || !status.LastHeartbeatAt.Equal(*succeeded) {
		t.Fatalf("last heartbeat = %v, want the earlier success %v", status.LastHeartbeatAt, succeeded)
	}
}

func TestRejectedIdentityIsPublishedAsUnauthorized(t *testing.T) {
	a, path := statusAgent(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "revoked", http.StatusUnauthorized)
	})

	a.sendHeartbeat(context.Background())

	if status := readPublicStatus(t, path); !status.Unauthorized || !status.LastAttemptFailed {
		t.Fatalf("status = %+v, want unauthorized", status)
	}
}

func TestStatusFileStartsFromThePersistedHeartbeat(t *testing.T) {
	a, path := statusAgent(t, heartbeatReply("active"))
	earlier := time.Now().Add(-3 * time.Minute).UTC().Truncate(time.Second)
	proof := []byte(earlier.Format(time.RFC3339Nano) + "\n")
	if err := os.WriteFile(filepath.Join(a.cfg.DataDir, "last_authenticated_heartbeat"), proof, 0o600); err != nil {
		t.Fatal(err)
	}

	a.publishStatus()

	status := readPublicStatus(t, path)
	if status.LastHeartbeatAt == nil || !status.LastHeartbeatAt.Equal(earlier) || status.LastAttemptAt != nil {
		t.Fatalf("status = %+v, want the persisted heartbeat %v and no attempt yet", status, earlier)
	}
}

func TestUnchangedStatusIsNotRewritten(t *testing.T) {
	a, path := statusAgent(t, heartbeatReply("active"))
	a.publishStatus()
	marker := []byte("left alone")
	if err := os.WriteFile(path, marker, 0o600); err != nil {
		t.Fatal(err)
	}

	a.publishStatus()

	if raw, err := os.ReadFile(path); err != nil || string(raw) != string(marker) { //nolint:gosec // test path
		t.Fatalf("status file = %q, %v; an unchanged status must not be rewritten", raw, err)
	}
	a.devices["new"] = &device{}
	a.publishStatus()
	if status := readPublicStatus(t, path); status.Printers != 1 {
		t.Fatalf("printers = %d, want the changed count to be published", status.Printers)
	}
}

func TestNoStatusFileWithoutConfiguration(t *testing.T) {
	a, path := statusAgent(t, heartbeatReply("active"))
	a.cfg.StatusFile = ""

	a.sendHeartbeat(context.Background())

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("status file stat error = %v, want nothing published", err)
	}
}

func TestPublicStatusDropsValuesItMayNotCarry(t *testing.T) {
	a, path := statusAgent(t, heartbeatReply("active"))
	a.version = "dev build"

	a.publishStatus()

	if status := readPublicStatus(t, path); status.AgentVersion != "0.0.0-dev" {
		t.Fatalf("agent version = %q, want the development placeholder", status.AgentVersion)
	}
}
