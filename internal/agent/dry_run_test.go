package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/evidence"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

func xeroxStyleFixture(t *testing.T) snmpfixture.Fixture {
	t.Helper()
	fixture, err := snmpfixture.Load("../snmp/testdata/corpus/kyocera_taskalfa_3253ci_synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	text := func(oid, value string) snmpfixture.Binding {
		return snmpfixture.Binding{OID: oid, Type: "string", String: &value}
	}
	number := func(oid string, value int64) snmpfixture.Binding {
		return snmpfixture.Binding{OID: oid, Type: "integer", Integer: &value}
	}
	for i := range fixture.Walks {
		walk := &fixture.Walks[i]
		for j := range walk.Bindings {
			if walk.Bindings[j].OID == "1.3.6.1.2.1.43.11.1.1.6.1.1" {
				walk.Bindings[j] = text(walk.Bindings[j].OID, "Black Toner S/N :CRUM-Z999ZZ00012")
			}
		}
		switch walk.Root {
		case "1.3.6.1.2.1.43.11.1.1":
			for row, name := range map[string]string{"3": "Magenta Toner", "4": "Yellow Toner"} {
				walk.Bindings = append(walk.Bindings,
					number("1.3.6.1.2.1.43.11.1.1.3.1."+row, int64(row[0]-'0')), number("1.3.6.1.2.1.43.11.1.1.5.1."+row, 3),
					text("1.3.6.1.2.1.43.11.1.1.6.1."+row, name), number("1.3.6.1.2.1.43.11.1.1.7.1."+row, 19),
					number("1.3.6.1.2.1.43.11.1.1.8.1."+row, 100), number("1.3.6.1.2.1.43.11.1.1.9.1."+row, 50))
			}
		case "1.3.6.1.2.1.43.12.1.1.4":
			walk.Bindings = append(walk.Bindings, text("1.3.6.1.2.1.43.12.1.1.4.1.3", "Magenta"), text("1.3.6.1.2.1.43.12.1.1.4.1.4", "Yellow"))
		}
	}
	return fixture
}

func TestDryRunShowsEveryBodyAndSendsNothing(t *testing.T) {
	fixture := xeroxStyleFixture(t)
	dial := func(snmp.Config) (snmp.Session, error) { return snmpfixture.NewSession(fixture) }
	cfg := config.Bare()
	cfg.DataDir = t.TempDir()
	cfg.SNMP.Communities = []string{"public"}
	cfg.IPP.Disabled = true
	key := make([]byte, boundary.LabelKeyBytes)
	report, err := DryRun(context.Background(), cfg, DryRunOptions{
		Hosts: []string{"192.0.2.10"}, Ranges: []string{"192.0.2.10/32"}, ExplainLabels: true, LabelKey: key, Dial: dial, Version: "2.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Printers != 1 || len(report.Requests) < 2 || report.BoundaryVersion != boundary.Version {
		t.Fatalf("report = %+v", report)
	}
	var heartbeat proto.TelemetryBatch
	if err := json.Unmarshal(report.Requests[0].Body, &heartbeat); err != nil || heartbeat.Health == nil ||
		heartbeat.Health.BoundaryVersion != 1 || heartbeat.Health.LedgerState != "on" || heartbeat.Health.EvidenceProtocol != 1 {
		t.Fatalf("heartbeat = %s, %v", report.Requests[0].Body, err)
	}
	all := ""
	for _, request := range report.Requests {
		all += string(request.Body)
	}
	if strings.Contains(all, "Z999ZZ00012") || !strings.Contains(all, `"supply_name":"Black Toner S/N :#"`) {
		t.Fatalf("the consumable serial must not leave: %s", all)
	}
	var explained bool
	for _, label := range report.Labels {
		if label.Field == "supply_name" && label.Original == "Black Toner S/N :CRUM-Z999ZZ00012" {
			explained = label.Sent == "Black Toner S/N :#" && label.EvidenceLabel != nil && label.EvidenceLabel.Clear != nil
		}
	}
	if !explained {
		t.Fatalf("labels = %+v", report.Labels)
	}
	var supply *evidence.Binding
	for _, request := range report.Requests {
		var batch proto.TelemetryBatch
		if json.Unmarshal(request.Body, &batch) != nil || batch.Kind != proto.KindEvidence {
			continue
		}
		var reading evidence.Reading
		if err := json.Unmarshal(batch.Evidence[0], &reading); err != nil {
			t.Fatal(err)
		}
		if reading.Mode != evidence.ModeSurvey || reading.Device.Serial == "" || reading.Snapshot.Identity == nil {
			t.Fatalf("evidence reading = %s", batch.Evidence[0])
		}
		for i := range reading.Snapshot.SNMP {
			if reading.Snapshot.SNMP[i].OID == "1.3.6.1.2.1.43.11.1.1.6.1.1" {
				supply = &reading.Snapshot.SNMP[i]
			}
		}
	}
	if supply == nil || supply.Label == nil || supply.Label.Clear == nil || *supply.Label.Clear != "Black Toner S/N :#" {
		t.Fatalf("the evidence survey must carry the supply description masked like the legacy name: %+v", supply)
	}
}
