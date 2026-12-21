package boundary

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type fakeSession struct {
	pdus     []snmp.PDU
	leak     []snmp.PDU
	requests []string
}

func (f *fakeSession) Get(oids []string) ([]snmp.PDU, error) {
	f.requests = append(f.requests, "get "+strings.Join(oids, ","))
	var out []snmp.PDU
	for _, oid := range oids {
		for _, pdu := range f.pdus {
			if pdu.OID == oid {
				out = append(out, pdu)
			}
		}
	}
	return out, nil
}

func (f *fakeSession) Walk(root string) ([]snmp.PDU, error) {
	f.requests = append(f.requests, "walk "+root)
	var out []snmp.PDU
	for _, pdu := range f.pdus {
		if strings.HasPrefix(pdu.OID, root+".") {
			out = append(out, pdu)
		}
	}
	return append(out, f.leak...), nil
}

func (f *fakeSession) Close() error { return nil }

func ricohDevice() *fakeSession {
	return &fakeSession{pdus: []snmp.PDU{
		snmp.StrPDU("1.3.6.1.2.1.1.1.0", "RICOH MP 501"),
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.367.1.1"),
		snmp.StrPDU("1.3.6.1.2.1.1.5.0", "printer-floor-2"),
		snmp.OIDPDU("1.3.6.1.2.1.25.3.2.1.2.1", "1.3.6.1.2.1.25.3.1.5"),
		snmp.OIDPDU("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1.4.1.367.1.1"),
		snmp.StrPDU("1.3.6.1.2.1.25.3.8.1.2.1", "/mnt/share"),
		snmp.IntPDU("1.3.6.1.2.1.43.10.2.1.4.1.1", 123456),
		snmp.IntPDU("1.3.6.1.4.1.367.3.2.1.2.19.5.1.9.1", 123456),
		snmp.StrPDU("1.3.6.1.4.1.2699.1.1.1.2.1", "job owner"),
	}}
}

func TestEnforceGuardRefusesOutsideTheBoundaryWithoutAPacket(t *testing.T) {
	inner := ricohDevice()
	var events []Event
	guard := NewGuard(inner, Options{Mode: Enforce, EnterpriseSubtree: true, Observe: func(e Event) { events = append(events, e) }})
	if _, err := guard.Walk("1.3.6.1.4.1.2699.1.1"); !errors.Is(err, ErrOutsideBoundary) {
		t.Fatalf("deny-root walk error = %v", err)
	}
	if _, err := guard.Walk("1.3.6.1.4.1.367.3.2.1.2.19.5.1"); !errors.Is(err, ErrOutsideBoundary) {
		t.Fatalf("enterprise walk before printer proof error = %v", err)
	}
	if _, err := guard.Walk("1.3.6.1.2.1.2.2.1.6"); !errors.Is(err, ErrOutsideBoundary) {
		t.Fatalf("a walk over the exact ifPhysAddress GETs error = %v", err)
	}
	if len(inner.requests) != 0 {
		t.Fatalf("refused requests reached the device: %v", inner.requests)
	}
	counts := guard.Counts()
	if counts.Denied != 2 || counts.Unproven != 1 || len(events) != 3 || events[0].Verdict != Denied {
		t.Fatalf("counts = %+v events = %+v", counts, events)
	}
}

func TestEnforceGuardLearnsTheOwnEnterpriseFromTheDevice(t *testing.T) {
	inner := ricohDevice()
	guard := NewGuard(inner, Options{Mode: Enforce, EnterpriseSubtree: true})
	if _, err := guard.Get([]string{"1.3.6.1.2.1.1.2.0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := guard.Walk("1.3.6.1.4.1.367.3.2.1.2.19.5.1"); !errors.Is(err, ErrOutsideBoundary) {
		t.Fatalf("sysObjectID alone must not open the enterprise tree, error = %v", err)
	}
	walked, err := guard.Walk("1.3.6.1.2.1.25.3")
	if err != nil {
		t.Fatal(err)
	}
	for _, pdu := range walked {
		if strings.HasPrefix(pdu.OID, "1.3.6.1.2.1.25.3.8.") {
			t.Fatalf("binding inside a deny root was kept: %v", pdu)
		}
	}
	got, err := guard.Walk("1.3.6.1.4.1.367.3.2.1.2.19.5.1")
	if err != nil || len(got) != 1 || got[0].Int != 123456 {
		t.Fatalf("own enterprise walk = %v, %v", got, err)
	}
	if roots := guard.EnterpriseRoots(); !reflect.DeepEqual(roots, []EnterpriseRoot{{367, SourceSys}}) {
		t.Fatalf("EnterpriseRoots = %v", roots)
	}
	if id := guard.Identity(); !id.Printer || len(id.HrDeviceIDs) != 1 {
		t.Fatalf("Identity = %+v", id)
	}
}

func TestEnforceGuardDropsBindingsPastTheRequestedRoot(t *testing.T) {
	inner := ricohDevice()
	inner.leak = []snmp.PDU{snmp.StrPDU("1.3.6.1.2.1.44.1.1", "next table"), snmp.StrPDU("1.3.6.1.2.1.43.5.1.1.16.1", "Owner Name")}
	guard := NewGuard(inner, Options{Mode: Enforce})
	got, err := guard.Walk("1.3.6.1.2.1.43")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].OID != "1.3.6.1.2.1.43.10.2.1.4.1.1" || guard.Counts().Dropped != 2 {
		t.Fatalf("Walk = %v, counts %+v", got, guard.Counts())
	}
}

func TestEnforceGuardKeepsAllowedOIDsOfAMixedGet(t *testing.T) {
	inner := ricohDevice()
	guard := NewGuard(inner, Options{Mode: Enforce, Seed: printerID("1.3.6.1.4.1.367.1.1"), EnterpriseSubtree: true})
	got, err := guard.Get([]string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.2699.1.1.1.2.1", "1.3.6.1.4.1.367.3.2.1.2.19.5.1.9.1"})
	if err != nil || len(got) != 2 {
		t.Fatalf("Get = %v, %v", got, err)
	}
	if want := "get 1.3.6.1.2.1.1.1.0,1.3.6.1.4.1.367.3.2.1.2.19.5.1.9.1"; inner.requests[0] != want {
		t.Fatalf("request = %q, want %q", inner.requests[0], want)
	}
	if _, err := guard.Get([]string{"1.3.6.1.4.1.2699.1.1.1.2.1"}); !errors.Is(err, ErrOutsideBoundary) {
		t.Fatalf("all-refused Get error = %v", err)
	}
}

func TestEnterpriseSwitchOffKeepsStandardRootsOnly(t *testing.T) {
	inner := ricohDevice()
	guard := NewGuard(inner, Options{Mode: Enforce, Seed: printerID("1.3.6.1.4.1.367.1.1"), EnterpriseSubtree: false})
	if _, err := guard.Walk("1.3.6.1.4.1.367.3.2.1.2.19.5.1"); !errors.Is(err, ErrOutsideBoundary) {
		t.Fatalf("enterprise walk with the switch off error = %v", err)
	}
	if _, err := guard.Walk("1.3.6.1.2.1.43"); err != nil {
		t.Fatal(err)
	}
}

func TestAuditGuardCountsButNeverChangesALegacyRead(t *testing.T) {
	inner := ricohDevice()
	inner.leak = []snmp.PDU{snmp.StrPDU("1.3.6.1.2.1.44.1.1", "next table")}
	direct, _ := (&fakeSession{pdus: inner.pdus, leak: inner.leak}).Walk("1.3.6.1.2.1.25.3")
	guard := NewGuard(inner, Options{Mode: Audit, Observe: func(Event) {}})
	walked, err := guard.Walk("1.3.6.1.2.1.25.3")
	if err != nil || !reflect.DeepEqual(walked, direct) {
		t.Fatalf("audit Walk changed the read: %v vs %v (%v)", walked, direct, err)
	}
	got, err := guard.Get([]string{"1.3.6.1.4.1.2699.1.1.1.2.1"})
	if err != nil || len(got) != 1 {
		t.Fatalf("audit Get of a denied OID = %v, %v; legacy reads are never blocked", got, err)
	}
	if _, err := guard.Walk("1.3.6.1.4.1.1602.1"); err != nil {
		t.Fatal(err)
	}
	counts := guard.Counts()
	if counts.Requests != 3 || counts.Denied != 1 || counts.Unproven != 1 || counts.Dropped != 4 {
		t.Fatalf("audit counts = %+v", counts)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReporterLogsEachKindOfEventOnce(t *testing.T) {
	var seen []Event
	SetReporter(func(e Event) { seen = append(seen, e) })
	defer SetReporter(nil)
	guard := NewGuard(ricohDevice(), Options{Mode: Audit})
	for range 3 {
		_, _ = guard.Get([]string{"1.3.6.1.4.1.2699.1.1.1.2.1"})
	}
	_, _ = guard.Get([]string{"1.3.6.1.2.1.4.20.1.1.1"})
	if len(seen) != 2 || seen[0].Op != "get" || seen[0].Mode != Audit || seen[0].Verdict.String() != "denied" {
		t.Fatalf("reported = %+v", seen)
	}
	if Enforce.String() != "enforce" || Audit.String() != "audit" {
		t.Fatal("mode names changed")
	}
}
