package agent

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/knownprinters"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type blockingSession struct {
	serial  string
	entered chan struct{}
	once    sync.Once
	release chan struct{}
}

func (s *blockingSession) Get(oids []string) ([]snmp.PDU, error) {
	s.once.Do(func() { close(s.entered) })
	<-s.release
	var out []snmp.PDU
	for _, oid := range oids {
		if oid == snmp.OIDPrtGeneralSerialNumber {
			out = append(out, snmp.StrPDU(oid, s.serial))
		}
	}
	return out, nil
}
func (s *blockingSession) Walk(string) ([]snmp.PDU, error) { <-s.release; return nil, nil }
func (s *blockingSession) Close() error                    { return nil }

// ADR-0073
func TestRegistryPathsDoNotWaitForAnInFlightPoll(t *testing.T) {
	a := discoveryProgressAgent(t, t.TempDir())
	a.knownPrinters = knownprinters.NewStore(a.cfg.KnownDevicesPath())
	d := &device{serial: "SLOW-1", host: "10.0.0.5", lastSeenAt: time.Now().UTC().Add(-2 * knownPrinterRetention)}
	a.devices[deviceKey("", d.serial)] = d
	session := &blockingSession{serial: d.serial, entered: make(chan struct{}), release: make(chan struct{})}
	a.dialFn = func(*device) (snmp.Session, error) { return session, nil }

	polled := make(chan struct{})
	go func() {
		defer close(polled)
		a.pollStatusFor(context.Background(), []*device{d}, true)
	}()
	select {
	case <-session.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the poll never reached the printer")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		a.attemptDiscovery(context.Background())
		_ = a.snapshotDevices()
		a.persistKnownDevices()
		markCounterCatchupPending([]*device{d})
		markAnchorCatchupPending([]*device{d}, true, true)
		_ = a.pendingCatchupDevices()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(session.release)
		t.Fatal("registry paths waited for the in-flight poll")
	}

	a.mu.Lock()
	_, registered := a.devices[deviceKey("", d.serial)]
	a.mu.Unlock()
	if registered {
		t.Fatal("the sweep did not age out the unanswered printer while it was polled")
	}
	close(session.release)
	select {
	case <-polled:
	case <-time.After(5 * time.Second):
		t.Fatal("the poll did not finish after the printer answered")
	}
	d.stateMu.Lock()
	lastSeen := d.lastSeenAt
	d.stateMu.Unlock()
	if time.Since(lastSeen) > time.Minute {
		t.Fatalf("the poll's result was not written back to the registered device: lastSeenAt = %s", lastSeen)
	}
}

// ADR-0073
func TestWorkingCopyUpdateMergesIntoTheRegisteredDevice(t *testing.T) {
	d := &device{serial: "S1", host: "10.0.0.5", counterCatchupGen: 1}
	d.ioMu.Lock()
	work := d.pollCopy()
	d.stateMu.Lock()
	d.host, d.counterCatchupGen = "10.0.0.9", 0
	d.stateMu.Unlock()
	work.update(func(d *device) { d.counterCatchupGen++ })
	work.update(func(d *device) { d.serialSource = serialSourceVendorOIDs })
	d.ioMu.Unlock()
	if work.host != "10.0.0.5" || work.counterCatchupGen != 2 {
		t.Fatalf("working copy = host %s generation %d", work.host, work.counterCatchupGen)
	}
	if d.host != "10.0.0.9" || d.counterCatchupGen != 1 || d.serialSource != serialSourceVendorOIDs {
		t.Fatalf("registered = host %s generation %d serialSource %d", d.host, d.counterCatchupGen, d.serialSource)
	}
	if work.origin != d || d.origin != nil {
		t.Fatal("the working copy does not resolve to its registered origin")
	}
}
