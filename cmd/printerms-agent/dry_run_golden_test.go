package main

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/golden"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files from the current output")

func TestDryRunOutputMatchesItsGoldenFile(t *testing.T) {
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "DCA_") {
			t.Setenv(name, "")
		}
	}
	fixtures, err := golden.LoadFixtures("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures {
		t.Run(fixture.ID, func(t *testing.T) {
			got, err := golden.NormalizeDryRun(dryRunOutput(t, fixture))
			if err != nil {
				t.Fatal(err)
			}
			if err := golden.Check(filepath.Join("testdata", "dry-run", fixture.ID+".json"), got, *updateGolden); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func dryRunOutput(t *testing.T, fixture snmpfixture.Fixture) []byte {
	cfg := config.Bare()
	cfg.DataDir = t.TempDir()
	cfg.SNMP.Communities = []string{"public"}
	cfg.IPP.Disabled = true
	if err := os.WriteFile(filepath.Join(cfg.DataDir, boundary.LabelKeyFile), golden.LabelKey, 0o600); err != nil {
		t.Fatal(err)
	}
	dial := func(snmp.Config) (snmp.Session, error) { return snmpfixture.NewSession(fixture) }
	var out bytes.Buffer
	if err := runDryRun(context.Background(), cfg, dial, golden.PrinterHost, true, &out); err != nil {
		encoded, encodeErr := golden.Encode(map[string]string{"error": err.Error()})
		if encodeErr != nil {
			t.Fatal(encodeErr)
		}
		return encoded
	}
	return out.Bytes()
}
