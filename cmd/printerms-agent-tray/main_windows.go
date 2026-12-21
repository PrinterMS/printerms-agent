//go:build windows

// ADR-0062
package main

import (
	"os"

	_ "github.com/PrinterMS/printerms-agent/internal/dllsearch"
	"github.com/PrinterMS/printerms-agent/internal/tray"
)

func main() {
	os.Exit(tray.Run())
}
