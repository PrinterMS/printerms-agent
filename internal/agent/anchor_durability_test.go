package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/knownprinters"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestBillingAnchorPersistsOfflineDeviceCatchupBeforeCommittingMonth(t *testing.T) {
	a, printer := newAnchorTestAgent(t)
	a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("printer is off") }
	a.checkAnchor(context.Background())

	month, err := a.cfg.LoadAnchorMonth()
	wantMonth := time.Now().In(a.effectiveReportLocation()).Format("2006-01")
	if err != nil || month != wantMonth {
		t.Fatalf("committed anchor month = %q, %v, want %q", month, err, wantMonth)
	}
	if !printer.counterCatchupPending || !printer.supplyCatchupPending {
		t.Fatalf("offline anchor flags = counter:%t supply:%t", printer.counterCatchupPending, printer.supplyCatchupPending)
	}
	hints, loadErr := a.knownPrinters.Load()
	if loadErr != nil || len(hints) != 1 || !hints[0].CounterPending || !hints[0].SupplyPending {
		t.Fatalf("durable offline anchor state = %+v, %v", hints, loadErr)
	}

	restarted := newTestAgent(t)
	restarted.cfg = a.cfg
	restarted.baselines = map[string]resetstate.Baseline{}
	restarted.knownPrinters = a.knownPrinters
	restarted.restoreKnownDevices()
	restored := restarted.snapshotDevices()
	if len(restored) != 1 || !restored[0].counterCatchupPending || !restored[0].supplyCatchupPending {
		t.Fatalf("restarted anchor catch-up state = %+v", restored)
	}
}

func TestBillingAnchorDoesNotCommitMonthWhenCompleteRetryStateCannotPersist(t *testing.T) {
	a, invalid := newAnchorTestAgent(t)
	invalid.sysDescr = "invalid\nprinter metadata"
	healthy := anchorTestDevice("ANCHOR-HEALTHY", "192.168.1.41")
	a.devices[deviceKey(healthy.manufacturer, healthy.serial)] = healthy
	a.dialFn = func(*device) (snmp.Session, error) { return nil, errors.New("printer is off") }
	a.checkAnchor(context.Background())

	month, err := a.cfg.LoadAnchorMonth()
	if err != nil || month != "" {
		t.Fatalf("anchor month committed after partial retry-state persistence: %q, %v", month, err)
	}
	hints, loadErr := a.knownPrinters.Load()
	if loadErr != nil || len(hints) != 1 || hints[0].Serial != healthy.serial {
		t.Fatalf("healthy partial retry state = %+v, %v", hints, loadErr)
	}
}

func TestBillingAnchorDoesNotCommitMonthForEmptyFleet(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = knownPrinterTestConfig(t.TempDir())
	a.knownPrinters = knownprinters.NewStore(a.cfg.KnownDevicesPath())
	a.anchorDay = 1
	a.checkAnchor(context.Background())
	month, err := a.cfg.LoadAnchorMonth()
	if err != nil || month != "" {
		t.Fatalf("empty-fleet anchor month = %q, %v", month, err)
	}
}

func newAnchorTestAgent(t *testing.T) (*Agent, *device) {
	t.Helper()
	a := newTestAgent(t)
	a.cfg = knownPrinterTestConfig(t.TempDir())
	a.knownPrinters = knownprinters.NewStore(a.cfg.KnownDevicesPath())
	a.baselines = map[string]resetstate.Baseline{}
	a.anchorDay = 1
	device := anchorTestDevice("ANCHOR-OFFLINE", "192.168.1.40")
	a.devices[deviceKey(device.manufacturer, device.serial)] = device
	return a, device
}

func anchorTestDevice(serial, host string) *device {
	return &device{
		serial: serial, manufacturer: "Kyocera", model: "TASKalfa", host: host,
		version: snmp.V2c, community: "public", snmpAvailable: true,
		identitySource: discovery.IdentitySourceSNMP, lastSeenAt: time.Now().UTC(), primed: true,
	}
}
