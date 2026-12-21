package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/agent"
	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func dryRunRicoh() *dryRunPrinter {
	printer := &dryRunPrinter{mib: map[string]snmp.PDU{}}
	for _, pdu := range []snmp.PDU{
		snmp.StrPDU(snmp.OIDSysDescr, "RICOH IM C3000"),
		snmp.OIDPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.367.1.1"),
		snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 48210),
		snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, "Z999ZZ00031"),
		snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner"),
		snmp.IntPDU("1.3.6.1.2.1.43.11.1.1.9.1.1", 40),
		snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.2", "Kovács Péter"),
		snmp.IntPDU("1.3.6.1.2.1.43.11.1.1.9.1.2", 20),
	} {
		printer.mib[pdu.OID] = pdu
	}
	return printer
}

func dryRunReport(t *testing.T, cfg *config.Config) agent.DryRunReport {
	t.Helper()
	printer := dryRunRicoh()
	dial := func(snmp.Config) (snmp.Session, error) { return printer, nil }
	var out bytes.Buffer
	if err := runDryRun(context.Background(), cfg, dial, "192.0.2.31", true, &out); err != nil {
		t.Fatal(err)
	}
	var report agent.DryRunReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("output is not one JSON report: %v\n%s", err, out.String())
	}
	if !strings.Contains(report.Notice, "nothing was sent") || len(report.Requests) == 0 || report.Requests[0].Path != "/api/v1/dca/telemetry" {
		t.Fatalf("report = %+v", report)
	}
	return report
}

func dryRunConfig(t *testing.T) *config.Config {
	cfg := config.Bare()
	cfg.DataDir = t.TempDir()
	cfg.SNMP.Communities = []string{"public"}
	cfg.IPP.Disabled = true
	return cfg
}

func TestRunDryRunPrintsWhatWouldLeaveAndWritesNothing(t *testing.T) {
	cfg := dryRunConfig(t)
	report := dryRunReport(t, cfg)
	if entries, _ := os.ReadDir(cfg.DataDir); len(entries) != 0 {
		t.Fatalf("a dry run writes nothing into the data directory, found %v", entries)
	}
	if !strings.Contains(report.LabelKeyNote, "temporary key") || !strings.Contains(report.LabelKeyNote, "differ") {
		t.Fatalf("without a key the report must say its fingerprints differ from a real run: %q", report.LabelKeyNote)
	}
}

func TestRunDryRunExplainsEvidenceFingerprintsWithTheInstalledKey(t *testing.T) {
	cfg := dryRunConfig(t)
	key := bytes.Repeat([]byte{7}, boundary.LabelKeyBytes)
	path := filepath.Join(cfg.DataDir, boundary.LabelKeyFile)
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	report := dryRunReport(t, cfg)
	after, _ := os.Stat(path)
	if report.LabelKeyNote != "" || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("an installed key is only read: note %q", report.LabelKeyNote)
	}
	if entries, _ := os.ReadDir(cfg.DataDir); len(entries) != 1 {
		t.Fatalf("the data directory still holds only the key, found %v", entries)
	}
	want := boundary.LabelHash(key, "Kovács Péter")
	var hashed, clear bool
	for _, label := range report.Labels {
		if label.Field != "evidence_label" {
			continue
		}
		switch label.Original {
		case "Kovács Péter":
			hashed = label.Sent == want && label.EvidenceLabel != nil && label.EvidenceLabel.Hash == want
		case "Black Toner":
			clear = label.Sent == "Black Toner" && label.EvidenceLabel != nil && label.EvidenceLabel.Clear != nil
		}
	}
	if !hashed || !clear {
		t.Fatalf("every evidence fingerprint is shown next to its local text: %+v", report.Labels)
	}
	evidenceBodies := ""
	for _, request := range report.Requests {
		var batch struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(request.Body, &batch) == nil && batch.Kind == "evidence" {
			evidenceBodies += string(request.Body)
		}
	}
	if !strings.Contains(evidenceBodies, want) || strings.Contains(evidenceBodies, "Kovács") {
		t.Fatalf("the evidence request carries the fingerprint the explanation names, never the local text: %s", evidenceBodies)
	}
}

func TestRunDryRunNeedsTargets(t *testing.T) {
	cfg := config.Bare()
	cfg.DataDir = t.TempDir()
	if err := runDryRun(context.Background(), cfg, nil, "", false, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "--dry-run-hosts") {
		t.Fatalf("error = %v", err)
	}
}

func TestParseOptionsReadsTheDryRunFlags(t *testing.T) {
	opts, err := parseOptions([]string{"--dry-run", "--dry-run-hosts", "192.0.2.31", "--explain-labels"})
	if err != nil || !opts.dryRun || opts.dryRunHosts != "192.0.2.31" || !opts.explainLabels {
		t.Fatalf("opts = %+v, %v", opts, err)
	}
}
