package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

const protectTestProbation = `{"schema_version":1,"nonce":"0123456789abcdef0123456789abcdef","target_version":"9.9.9","manifest_sequence":42}`

type tokenServer struct {
	*httptest.Server
	mu     sync.Mutex
	tokens []string
}

func newTokenServer(t *testing.T, accepted ...string) *tokenServer {
	t.Helper()
	s := &tokenServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		s.mu.Lock()
		s.tokens = append(s.tokens, got)
		s.mu.Unlock()
		for _, token := range accepted {
			if got == "Bearer "+token {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
				return
			}
		}
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	}))
	t.Cleanup(s.Close)
	return s
}

func enrolledAgent(t *testing.T, server *tokenServer, token string) *Agent {
	t.Helper()
	a := scopedAgent(t, "192.168.1.0/24")
	a.version = "9.9.9"
	a.installDir = t.TempDir()
	if err := config.MarkSetupReadsProtectedToken(a.installDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.cfg.TokenPath(), []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	a.client = client.New(server.URL, "9.9.9", client.WithToken(token))
	return a
}

func armProbation(t *testing.T, a *Agent) string {
	t.Helper()
	path := filepath.Join(a.cfg.DataDir, "agent-update-probation.json")
	if err := os.WriteFile(path, []byte(protectTestProbation), 0o444); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProtectAllowedIsFalseBeforeAnyHeartbeat(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	if a.protectAllowed() {
		t.Fatal("protectAllowed = true before this process had an authenticated heartbeat")
	}
}

func TestProtectAllowedIsTrueAfterAnAuthenticatedHeartbeat(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	a.sendHeartbeat(context.Background())
	if !a.protectAllowed() {
		t.Fatal("protectAllowed = false after an authenticated heartbeat with no pending update")
	}
}

func TestProtectAllowedStaysFalseWhenTheHeartbeatIsRejected(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_other"), "dca_live_one")
	a.sendHeartbeat(context.Background())
	if a.protectAllowed() {
		t.Fatal("protectAllowed = true although the heartbeat was not authenticated")
	}
}

func TestProtectAllowedStaysFalseWhileAnUpdateTransactionIsPending(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	probation := armProbation(t, a)
	a.sendHeartbeat(context.Background())
	if a.protectAllowed() {
		t.Fatal("protectAllowed = true during update probation: a rolled-back binary could not read the token")
	}
	if err := os.Remove(probation); err != nil {
		t.Fatal(err)
	}
	if !a.protectAllowed() {
		t.Fatal("protectAllowed = false after the transaction committed")
	}
}

func TestProtectAllowedClosesWhenAnUpdateIsArmedLater(t *testing.T) {
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	a.sendHeartbeat(context.Background())
	if !a.protectAllowed() {
		t.Fatal("precondition: protectAllowed should be true")
	}
	armProbation(t, a)
	if a.protectAllowed() {
		t.Fatal("protectAllowed = true after a transaction was armed")
	}
}

func TestHeartbeatNeverRewritesTheTokenFileWithoutPlatformProtection(t *testing.T) {
	if config.TokenProtectionAvailable() {
		t.Skip("platform protection exists here; see token_protect_windows_test.go")
	}
	a := enrolledAgent(t, newTokenServer(t, "dca_live_one"), "dca_live_one")
	a.sendHeartbeat(context.Background())
	raw, err := os.ReadFile(a.cfg.TokenPath())
	if err != nil || string(raw) != "dca_live_one" {
		t.Fatalf("token file = %q, %v, want it untouched", raw, err)
	}
	if got := heartbeatFields(t, a)["token_storage"]; got != "file" {
		t.Fatalf("token_storage = %v, want file", got)
	}
}
