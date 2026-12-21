package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

type fakeActivationServer struct {
	mu      sync.Mutex
	creates []proto.DeviceAuthorizationRequest
	polls   int
}

func (s *fakeActivationServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.URL.Path {
	case "/api/v1/dca/device-authorizations":
		var request proto.DeviceAuthorizationRequest
		_ = json.NewDecoder(r.Body).Decode(&request)
		s.creates = append(s.creates, request)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(proto.DeviceAuthorizationResponse{
			DeviceCode: request.DeviceCode, UserCode: request.UserCode,
			ExpiresAt: time.Now().Add(time.Hour), IntervalSeconds: 5,
		})
	case "/api/v1/dca/device-authorizations/token":
		s.polls++
		if len(s.creates) == 1 {
			_ = json.NewEncoder(w).Encode(proto.DeviceAuthorizationTokenResponse{Status: "denied"})
			return
		}
		_ = json.NewEncoder(w).Encode(proto.DeviceAuthorizationTokenResponse{
			Status: "approved", AgentID: "agent-1", Token: "dca_live_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			TokenPrefix: "dca_live_AAAAA", OrganizationName: "Teszt Kft", NetworkName: "Iroda", NodeName: "RECEPCIO",
		})
	default:
		http.NotFound(w, r)
	}
}

func TestActivatePubliclyWaitsForResumeAfterRejectionThenConnects(t *testing.T) {
	server := &fakeActivationServer{}
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()
	cfg := &config.Config{DataDir: t.TempDir(), ServerURL: httpServer.URL, CIDRs: []string{"10.20.0.0/24", "10.20.1.15"}}
	a := newTestAgent(t)
	a.cfg = cfg
	a.host = "RECEPCIO"
	a.client = client.New(httpServer.URL, "2.0.0")
	a.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	var console bytes.Buffer
	a.activationOutput = &console

	resumed := false
	a.activationWait = func(ctx context.Context, _ time.Duration) bool {
		if ctx.Err() != nil {
			return false
		}
		status, err := deviceauth.ReadStatus(cfg.ActivationStatusPath())
		if err == nil && status.State == deviceauth.StatusDenied && !resumed {
			resumed = true
			if err := deviceauth.RequestResume(cfg.ActivationResumePath()); err != nil {
				t.Errorf("request resume: %v", err)
			}
		}
		return true
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.ensureEnrolled(ctx); err != nil {
		t.Fatalf("ensureEnrolled: %v", err)
	}
	if !resumed || len(server.creates) != 2 {
		t.Fatalf("resumed=%v creates=%d", resumed, len(server.creates))
	}
	for _, request := range server.creates {
		if request.InstallTicket != "" || request.Hostname != "RECEPCIO" {
			t.Fatalf("public request=%+v", request)
		}
		if strings.Join(request.RequestedCIDRs, ",") != "10.20.0.0/24,10.20.1.15" {
			t.Fatalf("requested ranges=%q", request.RequestedCIDRs)
		}
	}
	if server.creates[0].UserCode == server.creates[1].UserCode {
		t.Fatal("resumed activation reused the rejected code")
	}
	if cfg.LoadToken() == "" || a.client.Token() == "" {
		t.Fatal("approved token not persisted or applied")
	}
	status, err := deviceauth.ReadStatus(cfg.ActivationStatusPath())
	if err != nil || status.State != deviceauth.StatusApproved || status.OrganizationName != "Teszt Kft" ||
		status.NetworkName != "Iroda" || status.NodeName != "RECEPCIO" {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	for _, expected := range []string{
		"AKTIVÁLÁSI KÓD: " + server.creates[0].UserCode,
		"elutasította",
		"AKTIVÁLÁSI KÓD: " + server.creates[1].UserCode,
		"Az ügynök csatlakozott a PrinterMS-hez.",
		"Hálózat:      Iroda",
	} {
		if !strings.Contains(console.String(), expected) {
			t.Fatalf("console output lacks %q:\n%s", expected, console.String())
		}
	}
}

func TestActivatePubliclyStopsWhenContextEnds(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	if err := deviceauth.WriteStatus(cfg.ActivationStatusPath(), deviceauth.Status{State: deviceauth.StatusDormant}); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t)
	a.cfg = cfg
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.activationWait = func(context.Context, time.Duration) bool { return false }
	if a.waitForActivationResume(ctx) {
		t.Fatal("canceled wait reported a resume")
	}
}
