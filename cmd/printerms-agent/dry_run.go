package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/agent"
	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/precheck"
)

// ADR-0647 ADR-0736
func runDryRun(ctx context.Context, cfg *config.Config, dial discovery.Dialer, targets string, explain bool, stdout io.Writer) error {
	if strings.TrimSpace(targets) == "" {
		targets = strings.Join(cfg.CIDRs, ",")
	}
	if strings.TrimSpace(targets) == "" {
		return errors.New("--dry-run needs printer addresses in --dry-run-hosts or scan ranges in the configuration")
	}
	ranges, hosts, err := precheck.Hosts(targets, displaylanguage.Current())
	if err != nil {
		return err
	}
	key, err := boundary.LoadLabelKey(cfg.DataDir)
	if err != nil {
		key = nil
	}
	ctx, cancel := agent.DryRunDeadline(ctx, len(hosts))
	defer cancel()
	report, err := agent.DryRun(ctx, cfg, agent.DryRunOptions{
		Hosts: hosts, Ranges: ranges, ExplainLabels: explain, LabelKey: key, Dial: dial, Version: version,
	})
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(report)
}
