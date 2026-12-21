package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type dryRunPrinter struct{ mib map[string]snmp.PDU }

func (p *dryRunPrinter) Get(oids []string) ([]snmp.PDU, error) {
	var out []snmp.PDU
	for _, oid := range oids {
		if pdu, ok := p.mib[strings.TrimPrefix(oid, ".")]; ok {
			out = append(out, pdu)
		}
	}
	return out, nil
}

func (p *dryRunPrinter) Walk(root string) ([]snmp.PDU, error) {
	root = strings.TrimPrefix(root, ".")
	var oids []string
	for oid := range p.mib {
		if strings.HasPrefix(oid+".", root+".") {
			oids = append(oids, oid)
		}
	}
	sort.Strings(oids)
	out := make([]snmp.PDU, 0, len(oids))
	for _, oid := range oids {
		out = append(out, p.mib[oid])
	}
	return out, nil
}

func (p *dryRunPrinter) Close() error { return nil }

func TestRunWalkDryRunWritesTheRedactedWalkLocally(t *testing.T) {
	printer := &dryRunPrinter{mib: map[string]snmp.PDU{}}
	for _, pdu := range []snmp.PDU{
		snmp.StrPDU(snmp.OIDSysDescr, "RICOH IM C3000"),
		snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.367.1.1"),
		snmp.StrPDU("1.3.6.1.2.1.1.6.0", "Pénzügy, 2. emelet"),
		snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 48210),
		snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, "G1234567890"),
	} {
		printer.mib[pdu.OID] = pdu
	}
	dial := func(snmp.Config) (snmp.Session, error) { return printer, nil }
	cfg := &config.Config{SNMP: config.SNMPConfig{Communities: []string{"public"}}}
	out := filepath.Join(t.TempDir(), "walk.json")
	var stdout bytes.Buffer

	err := runWalkDryRun(context.Background(), cfg, dial, "192.0.2.50", out, &stdout)
	again := runWalkDryRun(context.Background(), cfg, dial, "192.0.2.50", out, &stdout)

	if err != nil {
		t.Fatalf("runWalkDryRun() error = %v", err)
	}
	raw, readErr := os.ReadFile(out)
	if readErr != nil {
		t.Fatal(readErr)
	}
	text := string(raw)
	if strings.Contains(text, "G1234567890") || strings.Contains(text, "Pénzügy") || !strings.Contains(text, "SANITIZED-1") {
		t.Fatalf("dry-run file leaks identity or location: %s", text)
	}
	if !strings.Contains(text, "nothing was sent to PrinterMS") || !strings.Contains(stdout.String(), "Nothing was sent.") {
		t.Fatalf("dry run does not say it sent nothing: %s / %s", text, stdout.String())
	}
	if info, statErr := os.Stat(out); statErr != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("output permissions = %v, %v", info, statErr)
	}
	if again == nil {
		t.Fatal("dry run must refuse to overwrite an existing file")
	}
}

func TestRunWalkDryRunRequiresAPrinterAndAnOutputPath(t *testing.T) {
	cfg := &config.Config{}
	if err := runWalkDryRun(context.Background(), cfg, nil, "", "x.json", &bytes.Buffer{}); err == nil {
		t.Fatal("missing address must fail")
	}
	silent := func(snmp.Config) (snmp.Session, error) { return &dryRunPrinter{mib: map[string]snmp.PDU{}}, nil }
	err := runWalkDryRun(context.Background(), cfg, silent, "192.0.2.51", filepath.Join(t.TempDir(), "w.json"), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "no SNMP printer answered") {
		t.Fatalf("non-printer error = %v", err)
	}
}

func TestRunWalkDryRunHonoursTheSNMPMinimumVersion(t *testing.T) {
	printer := &dryRunPrinter{mib: map[string]snmp.PDU{}}
	for _, pdu := range []snmp.PDU{
		snmp.StrPDU(snmp.OIDSysDescr, "RICOH IM C3000"),
		snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.367.1.1"),
		snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 48210),
		snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, "G1234567890"),
	} {
		printer.mib[pdu.OID] = pdu
	}
	var dialed []snmp.Version
	dial := func(cfg snmp.Config) (snmp.Session, error) {
		dialed = append(dialed, cfg.Version)
		if cfg.Version != snmp.V1 {
			return nil, errors.New("timeout")
		}
		return printer, nil
	}
	cfg := &config.Config{SNMP: config.SNMPConfig{Communities: []string{"public"}, MinVersion: "v2c"}}
	out := filepath.Join(t.TempDir(), "walk.json")

	if err := runWalkDryRun(context.Background(), cfg, dial, "192.0.2.50", out, &bytes.Buffer{}); err == nil {
		t.Fatal("a v1-only printer was walked under min_version v2c")
	}
	for _, version := range dialed {
		if version == snmp.V1 {
			t.Fatalf("dialed v1 under min_version v2c: %v", dialed)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a walk file was written")
	}
}
