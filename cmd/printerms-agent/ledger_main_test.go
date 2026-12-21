package main

import (
	"os"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/ledger"
)

func TestMain(m *testing.M) {
	ledgerOnce.Do(func() { processLedger = ledger.Open(ledger.Options{}) })
	os.Exit(m.Run())
}
