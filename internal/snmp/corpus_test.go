package snmp_test

import (
	"path/filepath"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

func TestSNMPCorpusReplaysThroughProductionCollectors(t *testing.T) {
	paths, err := filepath.Glob("testdata/corpus/*.json")
	if err != nil {
		t.Fatalf("Glob() error = %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("SNMP corpus is empty")
	}
	fixtures := make([]snmpfixture.Fixture, 0, len(paths))

	for _, path := range paths {
		path := path
		t.Run(filepath.Base(path), func(t *testing.T) {
			fixture, loadErr := snmpfixture.Load(path)
			if loadErr != nil {
				t.Fatalf("Load() error = %v", loadErr)
			}
			fixtures = append(fixtures, fixture)
			failures := snmpfixture.Verify(fixture)

			for _, failure := range failures {
				t.Error(failure)
			}
		})
	}

	matrix, failures := snmpfixture.CertificationMatrix(fixtures)
	if len(failures) != 0 {
		t.Fatalf("CertificationMatrix() failures = %v", failures)
	}
	if len(matrix) != 0 {
		t.Fatalf("CertificationMatrix() = %v, want zero until real evidence is added", matrix)
	}
}
