package agent

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestUncoveredScanRanges(t *testing.T) {
	local := []string{"192.168.60.41", " 192.168.61.50 ", "192.168.62.0/24", "192.168.63.0/24", "10.0.0.0/24", "bogus"}
	scope := []string{"192.168.60.0/24", "192.168.62.0/24", "192.168.63.128/25", "10.0.0.0/24"}
	got := uncoveredScanRanges(local, scope)
	want := []string{"192.168.61.50", "192.168.63.0/24"}
	if !slices.Equal(got, want) {
		t.Fatalf("uncoveredScanRanges() = %v, want %v", got, want)
	}
	if got := uncoveredScanRanges(local[:1], []string{"192.168.60.41"}); len(got) != 0 {
		t.Fatalf("an exact bare-address match must count as covered, got %v", got)
	}
}

func TestHeartbeatReportsCanonicalLocalCIDRs(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir(), CIDRs: []string{"192.168.60.41", "192.168.61.5/24", "192.168.60.41", "fd00::/64"}}
	if got, want := a.heartbeatHealth().LocalCIDRs, []string{"192.168.60.41", "192.168.61.0/24"}; !slices.Equal(got, want) {
		t.Fatalf("health.local_cidrs = %v, want %v", got, want)
	}
	a.cfg.CIDRs = nil
	if got := a.heartbeatHealth().LocalCIDRs; got != nil {
		t.Fatalf("an agent.json without cidrs must omit local_cidrs, got %v", got)
	}
}

func TestRemoteScopeWarnsOnceAboutIgnoredLocalCIDRs(t *testing.T) {
	var logs bytes.Buffer
	a := &Agent{
		reconfigCh: make(chan struct{}),
		log:        slog.New(slog.NewTextHandler(&logs, nil)),
		cfg:        &config.Config{CIDRs: []string{"192.168.60.41", "192.168.61.50"}},
	}
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.60.41"}})
	if got := logs.String(); !strings.Contains(got, "ignored=[192.168.61.50]") {
		t.Fatalf("expected a warning naming only the uncovered address, got %q", got)
	}
	logs.Reset()
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.60.41"}})
	if logs.Len() != 0 {
		t.Fatalf("an unchanged scope must not repeat the warning, got %q", logs.String())
	}
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.60.41", "192.168.61.0/24"}})
	if strings.Contains(logs.String(), "agent.json cidrs") {
		t.Fatalf("a scope covering every local entry must not warn, got %q", logs.String())
	}
}
