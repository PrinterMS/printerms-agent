package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/precheck"
)

const checkBudget = 20 * time.Minute

const defaultCheckOut = "printerms-ellenorzes.html"

// ADR-0061
func runCheck(ctx context.Context, cfg *config.Config, dial discovery.Dialer, targets, outPath string, stdout io.Writer) error {
	language := displaylanguage.Current()
	messages := precheck.MessagesFor(language)
	ranges, hosts, err := precheck.Hosts(targets, language)
	if err != nil {
		return err
	}
	if outPath == "" {
		outPath = defaultCheckOut
	}
	ctx, cancel := context.WithTimeout(ctx, checkBudget)
	defer cancel()
	if dial == nil {
		dial = discovery.ProductionDialer
	}
	prober := discovery.NewProber(dial, cfg.SNMP.Communities, cfg.SNMP.V3, cfg.SNMPTimeout(), cfg.SNMP.Retries)
	prober.SetMinVersion(cfg.SNMPMinVersion())
	_, _ = fmt.Fprintf(stdout, messages.Checking, len(hosts))
	report := precheck.Run(ctx, precheck.Options{Language: language,
		Prober: prober, Dial: dial, V3: cfg.SNMP.V3, Timeout: cfg.SNMPTimeout(), Retries: cfg.SNMP.Retries,
	}, ranges, hosts, version, time.Now())
	jsonPath, err := precheck.WriteFiles(report, outPath)
	if err != nil {
		return err
	}
	if report.TimedOut {
		_, _ = fmt.Fprintf(stdout, messages.TimedOut+"\n", report.Probed, report.Requested)
	}
	_, err = fmt.Fprintf(stdout, messages.Finished, len(report.Printers), outPath, jsonPath)
	return err
}
