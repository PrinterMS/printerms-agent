package agent

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestFreshOrCorruptInstallationWaitsForAuthenticatedRole(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		cfg := &config.Config{DataDir: t.TempDir()}
		if corrupt {
			if err := os.WriteFile(cfg.AgentRoleStatePath(), []byte("damaged"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
		c := client.New(server.URL, "2.0.0", client.WithToken("test-token"))
		a := New(cfg, c, newTestAgent(t).queue, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
		if a.currentRole() != roleStandby {
			server.Close()
			t.Fatal("unknown initial role started polling")
		}
		a.sendInitialHeartbeat(context.Background(), func(context.Context, time.Duration) bool { return true })
		server.Close()
		if a.currentRole() != roleStandby {
			t.Fatal("failed initial heartbeat enabled polling")
		}
		a.applyRemoteConfig(client.RemoteConfig{Role: roleActive, ControlRequestedAt: time.Now()})
		if a.currentRole() != roleActive {
			t.Fatal("valid legacy server assignment did not enable collection")
		}
	}
}
