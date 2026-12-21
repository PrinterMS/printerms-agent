package config

import (
	"os"
	"testing"
)

func TestAgentRoleStateRoundTrip(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if role, err := cfg.LoadAgentRole(); err != nil || role != "" {
		t.Fatalf("missing role state = %q, %v", role, err)
	}
	if err := cfg.SaveAgentRole("standby"); err != nil {
		t.Fatalf("SaveAgentRole() error = %v", err)
	}
	if role, err := cfg.LoadAgentRole(); err != nil || role != "standby" {
		t.Fatalf("loaded role = %q, %v, want standby", role, err)
	}
}

func TestAgentRoleStateRejectsMalformedValues(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if err := cfg.SaveAgentRole("unexpected"); err == nil {
		t.Fatal("SaveAgentRole() accepted an invalid role")
	}
	if err := os.WriteFile(cfg.AgentRoleStatePath(), []byte("unexpected"), 0o600); err != nil {
		t.Fatalf("write malformed role state: %v", err)
	}
	if role, err := cfg.LoadAgentRole(); err == nil || role != "" {
		t.Fatalf("malformed role state = %q, %v", role, err)
	}
}
