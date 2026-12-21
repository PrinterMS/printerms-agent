package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeAgentJSON(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCollectionSwitchesDefaultToTheCompiledBoundary(t *testing.T) {
	cfg, err := Load(writeAgentJSON(t, `{"server_url":"https://api.printerms.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.CollectionChannels(), []string{"snmp", "ipp", "web"}) || !cfg.EnterpriseSubtree() ||
		!cfg.ClearLabels() || !cfg.SurveyAllowed() || !cfg.ReportPrinterAddress() || cfg.MaxSNMPRequestsPerSecond() != 10 {
		t.Fatalf("defaults = %+v", cfg.Collection)
	}
	if !cfg.LedgerEnabled() || cfg.Ledger.MaxMB != 256 || cfg.Ledger.MaxDays != 30 || cfg.Ledger.Required ||
		cfg.LedgerDir() != filepath.Join(cfg.DataDir, "ledger") {
		t.Fatalf("ledger defaults = %+v", cfg.Ledger)
	}
}

func TestCollectionSwitchesOnlyNarrow(t *testing.T) {
	cfg, err := Load(writeAgentJSON(t, `{"server_url":"https://api.printerms.com","ipp":{"disabled":true},
		"collection":{"channels":["web","IPP","snmp"],"enterprise_subtree":false,"labels":false,"survey":false,
		"max_snmp_requests_per_second":50,"report_printer_address":false},
		"ledger":{"enabled":false,"max_mb":100000,"max_days":-3}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.CollectionChannels(), []string{"snmp", "web"}) {
		t.Fatalf("ipp.disabled must remove ipp from the channels, got %v", cfg.CollectionChannels())
	}
	if cfg.EnterpriseSubtree() || cfg.ClearLabels() || cfg.SurveyAllowed() || cfg.ReportPrinterAddress() {
		t.Fatalf("switches = %+v", cfg.Collection)
	}
	if cfg.MaxSNMPRequestsPerSecond() != 10 {
		t.Fatalf("a local rate above the compiled ceiling must not raise it, got %d", cfg.MaxSNMPRequestsPerSecond())
	}
	if cfg.LedgerEnabled() || cfg.Ledger.MaxMB != 4096 || cfg.Ledger.MaxDays != 30 || cfg.Ledger.Required {
		t.Fatalf("ledger = %+v", cfg.Ledger)
	}
	cfg, err = Load(writeAgentJSON(t, `{"server_url":"https://api.printerms.com","collection":{"channels":[],"max_snmp_requests_per_second":2}}`))
	if err != nil || len(cfg.CollectionChannels()) != 0 || cfg.MaxSNMPRequestsPerSecond() != 2 {
		t.Fatalf("empty channels = %v, rate %d, %v", cfg.CollectionChannels(), cfg.MaxSNMPRequestsPerSecond(), err)
	}
}

func TestCollectionEnvironmentWinsOverTheFile(t *testing.T) {
	t.Setenv("DCA_COLLECTION_CHANNELS", "none")
	t.Setenv("DCA_COLLECTION_ENTERPRISE_SUBTREE", "false")
	t.Setenv("DCA_COLLECTION_LABELS", "0")
	t.Setenv("DCA_COLLECTION_SURVEY", "false")
	t.Setenv("DCA_COLLECTION_MAX_SNMP_REQUESTS_PER_SECOND", "3")
	t.Setenv("DCA_COLLECTION_REPORT_PRINTER_ADDRESS", "false")
	t.Setenv("DCA_LEDGER_ENABLED", "true")
	t.Setenv("DCA_LEDGER_MAX_MB", "64")
	t.Setenv("DCA_LEDGER_MAX_DAYS", "7")
	t.Setenv("DCA_LEDGER_REQUIRED", "true")
	cfg, err := Load(writeAgentJSON(t, `{"server_url":"https://api.printerms.com","collection":{"channels":["snmp"],"labels":true},"ledger":{"enabled":false}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CollectionChannels()) != 0 || cfg.EnterpriseSubtree() || cfg.ClearLabels() || cfg.SurveyAllowed() ||
		cfg.ReportPrinterAddress() || cfg.MaxSNMPRequestsPerSecond() != 3 {
		t.Fatalf("collection = %+v", cfg.Collection)
	}
	if !cfg.LedgerEnabled() || cfg.Ledger.MaxMB != 64 || cfg.Ledger.MaxDays != 7 || !cfg.Ledger.Required {
		t.Fatalf("ledger = %+v", cfg.Ledger)
	}
	t.Setenv("DCA_COLLECTION_CHANNELS", "snmp, web")
	cfg, err = Load(writeAgentJSON(t, `{"server_url":"https://api.printerms.com"}`))
	if err != nil || !reflect.DeepEqual(cfg.CollectionChannels(), []string{"snmp", "web"}) {
		t.Fatalf("env channel list = %v, %v", cfg.CollectionChannels(), err)
	}
}

func TestCollectionRejectsUnknownValues(t *testing.T) {
	for _, body := range []string{
		`{"server_url":"https://api.printerms.com","collection":{"channels":["snmp","pjl"]}}`,
		`{"server_url":"https://api.printerms.com","collection":{"channels":["snmp","snmp"]}}`,
	} {
		if _, err := Load(writeAgentJSON(t, body)); err == nil || !strings.Contains(err.Error(), "collection.channels") {
			t.Errorf("Load(%s) error = %v", body, err)
		}
	}
	if _, err := Load(writeAgentJSON(t, `{"server_url":"https://api.printerms.com","ledger":{"enabled":false,"required":true}}`)); err == nil ||
		!strings.Contains(err.Error(), "ledger.required") {
		t.Errorf("a required but disabled ledger error = %v", err)
	}
	for name, value := range map[string]string{"DCA_COLLECTION_LABELS": "maybe", "DCA_LEDGER_MAX_MB": "lots"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := Load(writeAgentJSON(t, `{"server_url":"https://api.printerms.com"}`)); err == nil || !strings.Contains(err.Error(), value) {
				t.Fatalf("Load with %s=%s error = %v", name, value, err)
			}
		})
	}
}

func TestNilConfigCollectsWithTheCompiledDefaults(t *testing.T) {
	var cfg *Config
	if !cfg.EnterpriseSubtree() || !cfg.ClearLabels() || !cfg.SurveyAllowed() || !cfg.ReportPrinterAddress() ||
		cfg.MaxSNMPRequestsPerSecond() != 10 || len(cfg.CollectionChannels()) != 3 || cfg.LedgerEnabled() {
		t.Fatal("nil config defaults changed")
	}
}
