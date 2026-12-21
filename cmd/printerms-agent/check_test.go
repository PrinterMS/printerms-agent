package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/precheck"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestRunCheckWritesALocalReportWithoutEnrollment(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "en")
	printer := &dryRunPrinter{mib: map[string]snmp.PDU{}}
	for _, pdu := range []snmp.PDU{
		snmp.StrPDU(snmp.OIDSysDescr, "RICOH IM C3000"),
		snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.367.1.1"),
		snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 48210),
		snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, "G1234567890"),
	} {
		printer.mib[pdu.OID] = pdu
	}
	dial := func(snmp.Config) (snmp.Session, error) { return printer, nil }
	out := filepath.Join(t.TempDir(), "report.html")
	var stdout bytes.Buffer

	if err := runCheck(context.Background(), config.Bare(), dial, "192.0.2.7", out, &stdout); err != nil {
		t.Fatalf("runCheck: %v", err)
	}
	page, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(page), "G1234567890") || !strings.Contains(string(page), "192.0.2.7") {
		t.Fatalf("report = %s", page)
	}
	if !strings.Contains(stdout.String(), "Printers found: 1") || !strings.Contains(stdout.String(), "Nothing was sent") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if err := runCheck(context.Background(), config.Bare(), dial, "", out, &stdout); err == nil {
		t.Fatal("a check without targets was accepted")
	}
}

func TestRunCheckUsesOneLanguageForConsoleHTMLAndJSON(t *testing.T) {
	for _, language := range []string{"hu", "en"} {
		t.Run(language, func(t *testing.T) {
			t.Setenv("PRINTERMS_LANGUAGE", language)
			printer := &dryRunPrinter{mib: map[string]snmp.PDU{
				snmp.OIDSysDescr:           snmp.StrPDU(snmp.OIDSysDescr, "RICOH IM C3000"),
				snmp.OIDSysObjectID:        snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.367.1.1"),
				snmp.OIDPrtMarkerLifeCount: snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 48210),
			}}
			dial := func(snmp.Config) (snmp.Session, error) { return printer, nil }
			out := filepath.Join(t.TempDir(), "report.html")
			var stdout bytes.Buffer
			if err := runCheck(context.Background(), config.Bare(), dial, "192.0.2.7", out, &stdout); err != nil {
				t.Fatal(err)
			}
			page, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(strings.TrimSuffix(out, ".html") + ".json")
			if err != nil {
				t.Fatal(err)
			}
			messages := precheck.MessagesFor(displaylanguage.Language(language))
			if !strings.Contains(stdout.String(), fmt.Sprintf(messages.Checking, 1)) || !strings.Contains(stdout.String(), fmt.Sprintf(messages.Finished, 1, out, strings.TrimSuffix(out, ".html")+".json")) {
				t.Fatal(stdout.String())
			}
			for _, content := range [][]byte{page, data} {
				if !strings.Contains(string(content), messages.Notice) || !strings.Contains(string(content), messages.CounterTotal) {
					t.Fatalf("mixed language: %s", content)
				}
			}
			if !strings.Contains(string(page), `lang="`+language+`"`) {
				t.Fatal("incorrect HTML language")
			}
		})
	}
}

func TestRunCheckHonoursTheSNMPMinimumVersion(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "en")
	var dialed []snmp.Version
	dial := func(cfg snmp.Config) (snmp.Session, error) {
		dialed = append(dialed, cfg.Version)
		return &dryRunPrinter{mib: map[string]snmp.PDU{}}, nil
	}
	cfg := config.Bare()
	cfg.SNMP.MinVersion = "v3"
	out := filepath.Join(t.TempDir(), "report.html")
	var stdout bytes.Buffer

	if err := runCheck(context.Background(), cfg, dial, "192.0.2.7", out, &stdout); err != nil {
		t.Fatalf("runCheck: %v", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("dialed %v under min_version v3 without credentials, want nothing", dialed)
	}
	if !strings.Contains(stdout.String(), "Printers found: 0") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}
