package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/resetstate"
)

// ADR-0082
func TestV3CredentialsUnmarshal(t *testing.T) {
	raw := `{
	  "server_url": "https://api.printerms.com",
	  "data_dir": ".",
	  "snmp": {
	    "v3": {
	      "username": "monitor",
	      "context_name": "MFP",
	      "auth_protocol": "SHA256",
	      "auth_passphrase": "authsecret",
	      "priv_protocol": "AES256",
	      "priv_passphrase": "privsecret"
	    }
	  }
	}`
	cfg := writeAndLoad(t, raw)
	v3 := cfg.SNMP.V3
	if v3 == nil {
		t.Fatal("v3 credentials did not unmarshal")
	} else if v3.Username != "monitor" || v3.ContextName != "MFP" || v3.AuthProtocol != "SHA256" || v3.AuthPassphrase != "authsecret" ||
		v3.PrivProtocol != "AES256" || v3.PrivPassphrase != "privsecret" {
		t.Fatalf("v3 fields not populated from snake_case keys: %+v", v3)
	}
}

func TestLoadRejectsAmbiguousV3SecurityConfiguration(t *testing.T) {
	raw := `{
	  "server_url": "https://api.printerms.com",
	  "data_dir": ".",
	  "snmp": {
	    "v3": {
	      "username": "monitor",
	      "auth_protocol": "SHA3",
	      "auth_passphrase": "authsecret"
	    }
	  }
	}`
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "snmp.v3") || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("Load() error = %v, want fail-closed SNMPv3 protocol rejection", err)
	}
}

// ADR-0082
func TestClampBoundsAggressiveTuning(t *testing.T) {
	raw := `{
	  "server_url": "https://api.printerms.com",
	  "data_dir": ".",
	  "snmp": { "timeout_seconds": 3600, "retries": 50 },
	  "intervals": {
	    "counters_minutes": 1,
	    "supplies_minutes": 999999,
	    "status_minutes": 999999,
	    "heartbeat_minutes": 999999,
	    "discovery_minutes": 1
	  },
	  "discovery": { "concurrency": 100000, "probe_delay_ms": -5 }
	}`
	cfg := writeAndLoad(t, raw)
	if cfg.SNMP.TimeoutSeconds != maxTimeoutSeconds {
		t.Errorf("timeout not clamped: %d", cfg.SNMP.TimeoutSeconds)
	}
	if cfg.SNMP.Retries != maxRetries {
		t.Errorf("retries not clamped: %d", cfg.SNMP.Retries)
	}
	if cfg.Discovery.Concurrency != maxConcurrency {
		t.Errorf("concurrency not clamped: %d", cfg.Discovery.Concurrency)
	}
	if cfg.Discovery.ProbeDelayMs != defaultProbeDelayMs {
		t.Errorf("negative probe delay not normalized to default: %d", cfg.Discovery.ProbeDelayMs)
	}
	if cfg.Discovery.MaxHosts != maxDiscoveryHosts {
		t.Errorf("max hosts default not applied: %d", cfg.Discovery.MaxHosts)
	}
	if cfg.Intervals.CountersMinutes != MinCounterIntervalMinutes ||
		cfg.Intervals.SuppliesMinutes != MaxSupplyIntervalMinutes ||
		cfg.Intervals.StatusMinutes != MaxStatusIntervalMinutes ||
		cfg.Intervals.HeartbeatMinutes != MaxHeartbeatIntervalMinutes ||
		cfg.Intervals.DiscoveryMinutes != MinDiscoveryIntervalMinutes {
		t.Errorf("intervals not clamped: %+v", cfg.Intervals)
	}
}

func TestDiscoveryHostBudgetClampsOversizedConfig(t *testing.T) {
	cfg := writeAndLoad(t, `{"server_url":"https://api.printerms.com","data_dir":".","discovery":{"max_hosts":2147483647}}`)
	if cfg.Discovery.MaxHosts != maxDiscoveryHosts {
		t.Fatalf("oversized discovery allocation allowed: %d", cfg.Discovery.MaxHosts)
	}
}

func TestResetBaselinesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c := &Config{DataDir: dir}
	in := map[string]resetstate.Baseline{
		"SER-1": {Total: 100, Unit: resetstate.UnitImpressions},
		"SER-2": {Total: 250, Unit: resetstate.UnitSheets},
	}
	if err := c.SaveResetBaselines(in); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := c.LoadResetBaselines()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got["SER-1"] != in["SER-1"] || got["SER-2"] != in["SER-2"] {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestEnsureDataDirWritable(t *testing.T) {
	c := &Config{DataDir: filepath.Join(t.TempDir(), "nested", "state")}
	if err := c.EnsureDataDirWritable(); err != nil {
		t.Fatalf("writable dir should pass: %v", err)
	}
	if _, err := os.Stat(c.DataDir); err != nil {
		t.Fatalf("data dir not created: %v", err)
	}
}

func writeAndLoad(t *testing.T, raw string) *Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	return cfg
}
