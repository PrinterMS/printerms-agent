package client

import (
	"context"
	"errors"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

func TestUpdateArtifactFallbackAddressesTheAPIRelay(t *testing.T) {
	c := New("https://api.printerms.com", "1.9.0")
	artifact := agentupdate.Artifact{URL: "https://agent.printerms.com/updates/v1.9.0/printerms-agent_update_windows_amd64.exe"}
	if _, err := c.updateArtifactFallback(context.Background(), "1.9.0", artifact); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("fallback without a token = %v, want ErrUnauthorized", err)
	}
	c.SetToken("device-token")
	request, err := c.updateArtifactFallback(context.Background(), "1.9.0", artifact)
	if err != nil {
		t.Fatalf("updateArtifactFallback() error = %v", err)
	}
	if got := request.URL.String(); got != "https://api.printerms.com/api/v1/dca/update-artifacts/v1.9.0/printerms-agent_update_windows_amd64.exe" {
		t.Fatalf("fallback URL = %s", got)
	}
	if request.Header.Get("Authorization") != "Bearer device-token" {
		t.Fatalf("fallback is not device-authenticated: %q", request.Header.Get("Authorization"))
	}
	if _, err := c.updateArtifactFallback(context.Background(), "1.9.0", agentupdate.Artifact{URL: "https://agent.printerms.com/updates/"}); err == nil {
		t.Fatal("an artifact URL without a file name was accepted")
	}
}
