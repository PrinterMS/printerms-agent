package golden_test

import (
	"context"
	"flag"
	"path/filepath"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/golden"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

var update = flag.Bool("update", false, "rewrite the golden files from the current output")

func TestEveryReadPathMatchesItsGoldenFile(t *testing.T) {
	fixtures, err := golden.LoadFixtures("../..")
	if err != nil {
		t.Fatal(err)
	}
	if len(fixtures) == 0 {
		t.Fatal("no fixtures found")
	}
	for _, path := range golden.Paths {
		t.Run(path, func(t *testing.T) {
			for _, fixture := range fixtures {
				t.Run(fixture.ID, func(t *testing.T) {
					if path == golden.PathDeviceWalk {
						t.Parallel()
					}
					session, err := snmpfixture.NewSession(fixture)
					if err != nil {
						t.Fatal(err)
					}
					got, err := golden.Render(context.Background(), path, golden.InputOf(fixture), session)
					if err != nil {
						t.Fatal(err)
					}
					if err := golden.Check(filepath.Join("testdata", "golden", path, fixture.ID+".json"), got, *update); err != nil {
						t.Fatal(err)
					}
				})
			}
		})
	}
}
