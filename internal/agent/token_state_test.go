package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

func unreadableTokenConfig(t *testing.T, serverURL string) *config.Config {
	t.Helper()
	cfg := &config.Config{DataDir: t.TempDir(), ServerURL: serverURL}
	if err := os.MkdirAll(cfg.TokenPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestEnsureEnrolledFailsClosedOnUnreadableToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"enrollment code", func(c *config.Config) { c.EnrollmentCode = "enroll-code" }},
		{"installation ticket", func(c *config.Config) { c.InstallationTicket = "dca_install_x" }},
		{"public activation", func(*config.Config) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				http.NotFound(w, r)
			}))
			defer server.Close()
			a := newTestAgent(t)
			a.cfg = unreadableTokenConfig(t, server.URL)
			tc.mutate(a.cfg)
			a.client = client.New(server.URL, "2.0.0")
			if err := a.ensureEnrolled(context.Background()); err == nil {
				t.Fatal("ensureEnrolled succeeded with an unreadable token")
			}
			if hits.Load() != 0 {
				t.Fatalf("server contacted %d times; want no enroll or activation", hits.Load())
			}
		})
	}
}
