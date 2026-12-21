package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/PrinterMS/printerms-agent/internal/rulegate"
)

func main() {
	definitions := flag.String("definitions", "modeldefs/definitions", "directory of <id>.json rules")
	corpus := flag.String("corpus", "internal/snmp/testdata/corpus", "directory of JSON fixtures")
	shadow := flag.String("shadow", "", "check the trial rules in this directory (agent/modeldefs/shadow) instead")
	flag.Parse()
	if *shadow != "" {
		ids, err := rulegate.CheckShadow(*shadow, *definitions)
		if err != nil {
			fmt.Fprintln(os.Stderr, "shadow model-definition gate:", err)
			os.Exit(1)
		}
		for _, id := range ids {
			fmt.Printf("TRIAL %s\n", id)
		}
		fmt.Printf("%d trial rules compile for shadow evaluation\n", len(ids))
		return
	}
	results, err := rulegate.Check(*definitions, *corpus)
	if err != nil {
		fmt.Fprintln(os.Stderr, "model-definition gate:", err)
		os.Exit(1)
	}
	for _, result := range results {
		fmt.Printf("PASS %-48s certified=%d captured_devices=%d\n", result.ID, result.Certified, result.Captured)
	}
	fmt.Printf("%d rules pass the evidence gate\n", len(results))
}
