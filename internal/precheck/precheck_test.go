package precheck

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type fakeSession struct {
	values map[string]snmp.PDU
	walks  map[string][]snmp.PDU
}

func (s *fakeSession) Get(oids []string) ([]snmp.PDU, error) {
	var out []snmp.PDU
	for _, oid := range oids {
		if value, ok := s.values[oid]; ok {
			out = append(out, value)
		}
	}
	return out, nil
}

func (s *fakeSession) Walk(root string) ([]snmp.PDU, error) {
	var out []snmp.PDU
	for prefix, pdus := range s.walks {
		if prefix == root || strings.HasPrefix(prefix, root+".") {
			out = append(out, pdus...)
		}
	}
	return out, nil
}

func (s *fakeSession) Close() error { return nil }

func kyoceraSession() *fakeSession {
	return &fakeSession{
		values: map[string]snmp.PDU{
			snmp.OIDPrtMarkerLifeCount:          snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 100),
			snmp.OIDPrtMarkerCounterUnit:        snmp.IntPDU(snmp.OIDPrtMarkerCounterUnit, 7),
			"1.3.6.1.4.1.1347.42.3.1.2.1.1.1.1": snmp.IntPDU("1.3.6.1.4.1.1347.42.3.1.2.1.1.1.1", 70),
			"1.3.6.1.4.1.1347.42.3.1.2.1.1.2.1": snmp.IntPDU("1.3.6.1.4.1.1347.42.3.1.2.1.1.2.1", 0),
			"1.3.6.1.4.1.1347.42.3.1.2.1.1.1.3": snmp.IntPDU("1.3.6.1.4.1.1347.42.3.1.2.1.1.1.3", 30),
			"1.3.6.1.4.1.1347.42.3.1.2.1.1.2.3": snmp.IntPDU("1.3.6.1.4.1.1347.42.3.1.2.1.1.2.3", 0),
		},
	}
}

func TestEvaluateClassifiesEachMetric(t *testing.T) {
	printer := Printer{Address: "192.0.2.5", Manufacturer: "Kyocera", Model: "TASKalfa 3253ci"}
	evaluate(kyoceraSession(), &printer, MessagesFor(displaylanguage.Hungarian))
	if printer.Counters.State != StateFull || !strings.Contains(printer.Counters.Detail, "bontás") {
		t.Fatalf("counters = %+v", printer.Counters)
	}
	if printer.Toner.State != StateMissing {
		t.Fatalf("toner = %+v", printer.Toner)
	}
	if printer.Overall() != StateMissing {
		t.Fatalf("overall = %s", printer.Overall())
	}

	totalOnly := Printer{Manufacturer: "Acme"}
	evaluate(&fakeSession{values: map[string]snmp.PDU{
		snmp.OIDPrtMarkerLifeCount: snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 5),
	}}, &totalOnly, MessagesFor(displaylanguage.Hungarian))
	if totalOnly.Counters.State != StatePartial {
		t.Fatalf("total-only counters = %+v", totalOnly.Counters)
	}
	empty := Printer{Manufacturer: "Acme"}
	evaluate(&fakeSession{}, &empty, MessagesFor(displaylanguage.Hungarian))
	if empty.Counters.State != StateMissing {
		t.Fatalf("empty counters = %+v", empty.Counters)
	}
}

func TestHostsExpandsDeduplicatesAndBounds(t *testing.T) {
	ranges, hosts, err := Hosts("192.0.2.0/30, 192.0.2.1 ,", "hu")
	if err != nil || len(ranges) != 2 || len(hosts) != 2 {
		t.Fatalf("Hosts = %v %v %v", ranges, hosts, err)
	}
	if _, _, err := Hosts(" , ", "hu"); err == nil {
		t.Fatal("an empty target list was accepted")
	}
	if _, _, err := Hosts("10.0.0.0/19", "hu"); err == nil {
		t.Fatal("a range above the limit was accepted")
	}
	if _, _, err := Hosts("not-an-address", "hu"); err == nil {
		t.Fatal("a malformed address was accepted")
	}
}

func TestRunAndWriteFilesProduceAReportWithoutSerials(t *testing.T) {
	dial := func(cfg snmp.Config) (snmp.Session, error) {
		if cfg.Host != "192.0.2.10" {
			return nil, errors.New("no answer")
		}
		session := kyoceraSession()
		session.values[snmp.OIDSysDescr] = snmp.StrPDU(snmp.OIDSysDescr, "KYOCERA Document Solutions Printing System")
		session.values[snmp.OIDSysObjectID] = snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.1347.41")
		session.values[snmp.OIDPrtGeneralSerialNumber] = snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, "SECRET-SERIAL-1")
		session.values[snmp.OIDHrDeviceDescr] = snmp.StrPDU(snmp.OIDHrDeviceDescr, "TASKalfa 3253ci")
		return session, nil
	}
	prober := discovery.NewProber(dial, []string{"public"}, nil, time.Second, 0)
	report := Run(context.Background(), Options{Prober: prober, Dial: dial, Timeout: time.Second}, []string{"192.0.2.8/29"},
		[]string{"192.0.2.9", "192.0.2.10"}, "1.8.0", time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC))
	if report.Probed != 2 || len(report.Printers) != 1 || report.Printers[0].Counters.State != StateFull {
		t.Fatalf("report = %+v", report)
	}

	htmlPath := filepath.Join(t.TempDir(), "check.html")
	jsonPath, err := WriteFiles(report, htmlPath)
	if err != nil {
		t.Fatalf("WriteFiles: %v", err)
	}
	page, _ := os.ReadFile(htmlPath)
	data, _ := os.ReadFile(jsonPath)
	for name, content := range map[string][]byte{"html": page, "json": data} {
		if strings.Contains(string(content), "SECRET-SERIAL-1") {
			t.Fatalf("%s report contains the serial number", name)
		}
	}
	if !strings.Contains(string(page), "192.0.2.10") || !strings.Contains(string(page), "teljesen támogatott") {
		t.Fatalf("html report = %s", page)
	}
	var decoded Report
	if err := json.Unmarshal(data, &decoded); err != nil || len(decoded.Printers) != 1 {
		t.Fatalf("json report = %s, %v", data, err)
	}
	if _, err := WriteFiles(report, htmlPath); err == nil {
		t.Fatal("an existing report was overwritten")
	}
	if page := RenderHTML(Report{Notice: MessagesFor("hu").Notice}); !strings.Contains(string(page), "Egyik cím sem válaszolt") {
		t.Fatalf("empty report = %s", page)
	}
}

func kyoceraDial(cfg snmp.Config) (snmp.Session, error) {
	if cfg.Context != nil && cfg.Context.Err() != nil {
		return nil, cfg.Context.Err()
	}
	session := kyoceraSession()
	session.values[snmp.OIDSysDescr] = snmp.StrPDU(snmp.OIDSysDescr, "KYOCERA Document Solutions Printing System")
	session.values[snmp.OIDSysObjectID] = snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.1347.41")
	session.values[snmp.OIDHrDeviceDescr] = snmp.StrPDU(snmp.OIDHrDeviceDescr, "TASKalfa 3253ci")
	return session, nil
}

func manyHosts(t *testing.T, count int) []string {
	t.Helper()
	_, hosts, err := Hosts("10.0.0.0/23", "en")
	if err != nil {
		t.Fatal(err)
	}
	return hosts[:count]
}

func TestRunReportsTimeoutAndEvaluatesFoundPrintersWithFreshContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	hosts := manyHosts(t, 200)
	prober := discovery.NewProber(kyoceraDial, []string{"public"}, nil, time.Second, 0)
	report := Run(ctx, Options{Language: "en", Prober: prober, Dial: kyoceraDial, Timeout: time.Second, Concurrency: 1},
		[]string{"10.0.0.0/24"}, hosts, "1.8.0", time.Now())
	if !report.TimedOut || report.Probed == 0 || report.Probed >= len(hosts) || report.Requested != len(hosts) {
		t.Fatalf("timed out = %v, probed %d of %d", report.TimedOut, report.Probed, report.Requested)
	}
	if len(report.Printers) == 0 {
		t.Fatal("no printers were found before the deadline")
	}
	for _, printer := range report.Printers {
		if printer.Counters.State != StateFull {
			t.Fatalf("printer %s was not evaluated after the deadline: %+v", printer.Address, printer.Counters)
		}
	}
	if page := RenderHTML(report); !strings.Contains(string(page), "time limit") {
		t.Fatalf("timeout not shown in report: %s", page)
	}
}

func TestRunSkipsFreshEvaluationAfterUserCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(300*time.Millisecond, cancel)
	defer timer.Stop()
	hosts := manyHosts(t, 200)
	prober := discovery.NewProber(kyoceraDial, []string{"public"}, nil, time.Second, 0)
	report := Run(ctx, Options{Language: "en", Prober: prober, Dial: kyoceraDial, Timeout: time.Second, Concurrency: 1},
		[]string{"10.0.0.0/24"}, hosts, "1.8.0", time.Now())
	if report.TimedOut || report.Probed >= len(hosts) {
		t.Fatalf("timed out = %v, probed %d", report.TimedOut, report.Probed)
	}
	for _, printer := range report.Printers {
		if printer.Counters.State == StateFull {
			t.Fatalf("printer %s was evaluated after the user cancelled", printer.Address)
		}
	}
}
