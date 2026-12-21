package agent

import (
	"bytes"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestBudgetRemoteCIDRsKeepsOneSixteenInCloudOrder(t *testing.T) {
	kept, over := budgetRemoteCIDRs([]string{"10.1.0.0/17", "10.2.0.0/16", "10.3.0.0/18", "10.4.0.0/18", "10.5.0.1", "fd00::/112"})
	if want := []string{"10.1.0.0/17", "10.3.0.0/18", "10.4.0.0/18"}; !slices.Equal(kept, want) {
		t.Fatalf("kept=%v want %v", kept, want)
	}
	if want := []string{"10.2.0.0/16", "10.5.0.1", "fd00::/112"}; !slices.Equal(over, want) {
		t.Fatalf("overBudget=%v want %v", over, want)
	}
	if kept, over := budgetRemoteCIDRs([]string{"10.9.0.0/16"}); len(kept) != 1 || len(over) != 0 {
		t.Fatalf("a single /16 must fit: kept=%v over=%v", kept, over)
	}
	if scanRangeAddresses("not-a-range") <= maxCloudScanAddresses || scanRangeAddresses("fd00::/64") <= maxCloudScanAddresses {
		t.Fatal("unparseable or huge entries must never fit")
	}
}

func TestRemoteScopeOverBudgetIsReportedNotSwept(t *testing.T) {
	var logs bytes.Buffer
	a := &Agent{reconfigCh: make(chan struct{}), log: slog.New(slog.NewTextHandler(&logs, nil)),
		cfg: &config.Config{CIDRs: []string{"10.1.0.0/24"}}}
	cidrs := make([]string, 0, 8)
	for i := 1; i <= 8; i++ {
		cidrs = append(cidrs, fmt.Sprintf("10.%d.0.0/16", i))
	}
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: cidrs})
	if want := []string{"10.1.0.0/16"}; !slices.Equal(a.remoteCIDRs, want) {
		t.Fatalf("swept scope=%v want %v", a.remoteCIDRs, want)
	}
	if len(a.remoteRejected) != 7 || !slices.Contains(a.remoteRejected, "10.8.0.0/16") {
		t.Fatalf("over-budget entries must be reported: %v", a.remoteRejected)
	}
	if !strings.Contains(logs.String(), "beyond this computer's own networks") || !strings.Contains(logs.String(), "10.1.0.0/16") {
		t.Fatalf("expected the outside-network notice, got %q", logs.String())
	}
}

func TestRemoteScopeInsideLocalNetworksLogsNothingExtra(t *testing.T) {
	var logs bytes.Buffer
	a := &Agent{reconfigCh: make(chan struct{}), log: slog.New(slog.NewTextHandler(&logs, nil)),
		cfg: &config.Config{CIDRs: []string{"192.168.60.0/24"}}}
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.60.0/25"}})
	if strings.Contains(logs.String(), "beyond this computer's own networks") {
		t.Fatalf("a range inside the local networks must not be flagged: %q", logs.String())
	}
	logs.Reset()
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.60.0/25", "192.168.70.0/24"}})
	if !strings.Contains(logs.String(), "ranges=[192.168.70.0/24]") {
		t.Fatalf("only the outside range must be named: %q", logs.String())
	}
	logs.Reset()
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.60.0/25", "192.168.70.0/24"}})
	if logs.Len() != 0 {
		t.Fatalf("an unchanged scope must not repeat the notice: %q", logs.String())
	}
}
