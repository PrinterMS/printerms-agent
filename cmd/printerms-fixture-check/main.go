package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

func main() {
	directory := flag.String("dir", "internal/snmp/testdata/corpus", "directory containing JSON fixtures")
	requireComplete := flag.Bool("require-complete", false, "fail unless at least one model/firmware has all three certified signals")
	flag.Parse()

	if err := run(*directory, *requireComplete); err != nil {
		fmt.Fprintln(os.Stderr, "fixture check:", err)
		os.Exit(1)
	}
}

func run(directory string, requireComplete bool) error {
	paths, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil {
		return fmt.Errorf("list fixtures: %w", err)
	}
	if len(paths) == 0 {
		return fmt.Errorf("no JSON fixtures in %s", directory)
	}

	fixtures := make([]snmpfixture.Fixture, 0, len(paths))
	for _, path := range paths {
		fixture, loadErr := snmpfixture.Load(path)
		if loadErr != nil {
			return fmt.Errorf("%s: %w", path, loadErr)
		}
		if failures := snmpfixture.Verify(fixture); len(failures) > 0 {
			return fmt.Errorf("%s: replay failed: %v", path, failures)
		}
		fixtures = append(fixtures, fixture)
		fmt.Printf("PASS %-44s evidence=%s\n", fixture.ID, fixture.Evidence.Level)
	}

	matrix, failures := snmpfixture.CertificationMatrix(fixtures)
	if len(failures) > 0 {
		return fmt.Errorf("certification failures: %v", failures)
	}
	complete := 0
	for _, row := range matrix {
		if row.Complete() {
			complete++
		}
		fmt.Printf("CERT %-16s %-28s firmware=%-16s counter=%t toner=%t errors=%t complete=%t\n",
			row.Manufacturer, row.Model, row.Firmware, row.Counter, row.Toner, row.Errors, row.Complete())
	}
	if requireComplete && complete == 0 {
		return fmt.Errorf("no model/firmware has complete certified coverage")
	}
	if len(matrix) == 0 {
		fmt.Println("CERT none (synthetic and captured drafts do not count)")
	}
	return nil
}
