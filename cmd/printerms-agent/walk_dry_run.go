package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/devicewalk"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const walkDryRunBudget = 5 * time.Minute

type walkDryRunReport struct {
	Notice  string           `json:"notice"`
	Stats   devicewalk.Stats `json:"stats"`
	Roots   []string         `json:"roots"`
	Fixture any              `json:"fixture"`
}

// ADR-0061
func runWalkDryRun(ctx context.Context, cfg *config.Config, dial discovery.Dialer, host, outPath string, stdout io.Writer) error {
	if host == "" || outPath == "" {
		return errors.New("--walk-device needs a printer address and --walk-out a new output file")
	}
	ctx, cancel := context.WithTimeout(ctx, walkDryRunBudget)
	defer cancel()
	prober := discovery.NewProber(dial, cfg.SNMP.Communities, cfg.SNMP.V3, cfg.SNMPTimeout(), cfg.SNMP.Retries)
	prober.SetMinVersion(cfg.SNMPMinVersion())
	ident, err := prober.Probe(ctx, host)
	if err != nil || ident == nil || !ident.SNMPAvailable {
		return fmt.Errorf("no SNMP printer answered at %s with the configured credentials", host)
	}
	sess, err := dialEnforced(cfg, dial, snmp.Config{
		Context: ctx, Host: host, Version: ident.Version, Community: ident.Community, V3: cfg.SNMP.V3,
		Timeout: cfg.SNMPTimeout(), Retries: cfg.SNMP.Retries, MaxRepetitions: 10, RequestPause: 20 * time.Millisecond,
	}, ident.SysObjectID)
	if err != nil {
		return fmt.Errorf("connect %s: %w", host, err)
	}
	defer func() { _ = sess.Close() }()
	fixture, stats, err := devicewalk.Walk(ctx, sess, devicewalk.Identity{
		Manufacturer: ident.Manufacturer, Model: ident.Model, Firmware: ident.Firmware,
		Serial: ident.Serial, SysObjectID: ident.SysObjectID,
	}, "field-walk-dry-run", time.Now())
	if err != nil {
		return fmt.Errorf("walk %s: %w", host, err)
	}
	raw, err := json.MarshalIndent(walkDryRunReport{
		Notice: "Local dry run: this file was written on this computer and nothing was sent to PrinterMS. " +
			"A device-support request uploads exactly this content.",
		Stats: stats, Roots: devicewalk.Roots(ident.SysObjectID), Fixture: fixture,
	}, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", outPath, err)
	}
	if _, err := file.Write(append(raw, '\n')); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Wrote %s: %d values from %d sections (%d redacted, %d dropped). Nothing was sent.\n",
		outPath, stats.Bindings, stats.Roots, stats.Redacted, stats.Dropped)
	return err
}

// ADR-0645
func dialEnforced(cfg *config.Config, dial discovery.Dialer, snmpConfig snmp.Config, sysObjectID string) (snmp.Session, error) {
	seed := boundary.Identity{Printer: true}
	if oid, err := boundary.ParseOID(sysObjectID); err == nil {
		seed.SysObjectID = oid
	}
	opts := boundary.Options{Mode: boundary.Enforce, Seed: seed, EnterpriseSubtree: cfg.EnterpriseSubtree()}
	if dial != nil {
		sess, err := dial(snmpConfig)
		if err != nil {
			return nil, err
		}
		return boundary.NewGuard(sess, opts), nil
	}
	guard, err := boundary.DialSNMP(boundary.SNMPDial{Config: snmpConfig, Guard: opts, RequestsPerSecond: cfg.MaxSNMPRequestsPerSecond()})
	if err != nil {
		return nil, err
	}
	return guard, nil
}
