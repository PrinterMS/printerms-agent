package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInstallTokenComesFromEnvironmentAndIsNeverSerialized(t *testing.T) {
	t.Setenv("DCA_SERVER_URL", "https://api.printerms.com")
	t.Setenv("DCA_DATA_DIR", t.TempDir())
	t.Setenv("DCA_INSTALL_TOKEN", " K7QM4P2XABCDEFGHIJKLMNOPQR ")
	cfg, err := Load(t.TempDir() + "/missing.json")
	if err != nil {
		t.Fatalf("Load env-only: %v", err)
	}
	if cfg.InstallToken != "K7QM4P2XABCDEFGHIJKLMNOPQR" {
		t.Fatalf("InstallToken=%q", cfg.InstallToken)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "K7QM4P2X") {
		t.Fatalf("install token serialized: %s", encoded)
	}
}
