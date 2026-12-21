package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/installtoken"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

const serviceInstallToken = "K7QM4P2XABCDEFGHIJKLMNOPQR"

type installLinkServer struct {
	mu      sync.Mutex
	creates []proto.DeviceAuthorizationRequest
	refuse  bool
}

func (s *installLinkServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.URL.Path {
	case "/api/v1/dca/device-authorizations":
		var request proto.DeviceAuthorizationRequest
		_ = json.NewDecoder(r.Body).Decode(&request)
		s.creates = append(s.creates, request)
		if request.InstallToken != "" && s.refuse {
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"code":"dca_install_link_invalid"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(proto.DeviceAuthorizationResponse{
			DeviceCode: request.DeviceCode, UserCode: request.UserCode, ExpiresAt: time.Now().Add(time.Hour),
			IntervalSeconds: 5, AutoApproved: request.InstallToken == serviceInstallToken,
		})
	case "/api/v1/dca/device-authorizations/token":
		_ = json.NewEncoder(w).Encode(proto.DeviceAuthorizationTokenResponse{
			Status: "approved", AgentID: "agent-1", Token: "dca_live_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			TokenPrefix: "dca_live_AAAAA", OrganizationName: "Teszt Kft", NetworkName: "Iroda", NodeName: "RECEPCIO",
		})
	default:
		http.NotFound(w, r)
	}
}

func runInstallLinkActivation(t *testing.T, server *installLinkServer, cfg *config.Config) (string, string) {
	t.Helper()
	httpServer := httptest.NewServer(server)
	t.Cleanup(httpServer.Close)
	cfg.ServerURL = httpServer.URL
	a := newTestAgent(t)
	a.cfg = cfg
	a.host = "RECEPCIO"
	a.client = client.New(httpServer.URL, "2.0.0")
	var logs, console bytes.Buffer
	a.log = slog.New(slog.NewTextHandler(&logs, nil))
	a.activationOutput = &console
	a.activationWait = func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.ensureEnrolled(ctx); err != nil {
		t.Fatalf("ensureEnrolled: %v", err)
	}
	if cfg.LoadToken() == "" {
		t.Fatal("token not persisted")
	}
	return logs.String(), console.String()
}

func TestActivatePubliclyUsesInstallerTokenFileOnceAndRemovesIt(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	if err := os.WriteFile(installtoken.Path(cfg.DataDir), []byte(strings.ToLower(serviceInstallToken)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := &installLinkServer{}
	logs, console := runInstallLinkActivation(t, server, cfg)
	if len(server.creates) != 1 || server.creates[0].InstallToken != serviceInstallToken {
		t.Fatalf("creates=%+v", server.creates)
	}
	if _, err := os.Stat(installtoken.Path(cfg.DataDir)); !os.IsNotExist(err) {
		t.Fatalf("token file kept after approval: %v", err)
	}
	if strings.Contains(logs, serviceInstallToken) || !strings.Contains(logs, "OPQR") {
		t.Fatalf("log leaks the token or lacks its hint:\n%s", logs)
	}
	if strings.Contains(console, "AKTIVÁLÁSI KÓD") {
		t.Fatalf("auto-approved install showed a code:\n%s", console)
	}
}

func TestActivatePubliclyFallsBackWhenEnvTokenIsRefused(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir(), InstallToken: serviceInstallToken}
	_ = os.WriteFile(installtoken.Path(cfg.DataDir), []byte(serviceInstallToken), 0o600)
	server := &installLinkServer{refuse: true}
	_, console := runInstallLinkActivation(t, server, cfg)
	if len(server.creates) != 2 || server.creates[1].InstallToken != "" {
		t.Fatalf("creates=%+v", server.creates)
	}
	if !strings.Contains(console, "AKTIVÁLÁSI KÓD") {
		t.Fatalf("fallback showed no code:\n%s", console)
	}
	if _, err := os.Stat(installtoken.Path(cfg.DataDir)); !os.IsNotExist(err) {
		t.Fatalf("refused token file kept: %v", err)
	}
}
