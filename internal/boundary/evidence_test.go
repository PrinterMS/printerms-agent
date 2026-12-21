package boundary

import (
	"errors"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestEvidenceReaderEnforcesTheBoundaryOnAnAuditSession(t *testing.T) {
	device := ricohDevice()
	guard := NewGuard(device, Options{Mode: Audit, Seed: Identity{SysObjectID: MustOID("1.3.6.1.4.1.367.1.1"), Printer: true}, EnterpriseSubtree: true})
	reader := guard.Evidence(false)
	if !reader.Allows("1.3.6.1.2.1.43") || reader.Allows("1.3.6.1.2.1.4") || reader.Allows("x") {
		t.Fatal("allows follows the compiled roots")
	}
	if _, err := reader.Walk(snmp.WalkRequest{Root: "1.3.6.1.2.1.4"}); !errors.Is(err, ErrOutsideBoundary) {
		t.Fatalf("a denied root is refused even in audit mode: %v", err)
	}
	result, err := reader.Walk(snmp.WalkRequest{Root: "1.3.6.1.2.1.25.3"})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range result.Values {
		if v.OID == "1.3.6.1.2.1.25.3.8.1.2.1" {
			t.Fatalf("a deny root under the walked root is skipped: %+v", result.Values)
		}
	}
	values, err := reader.Get([]string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.4.1.2699.1.1.1.2.1"})
	if err != nil || len(values) != 2 {
		t.Fatalf("values = %+v, %v", values, err)
	}
	if reader.Identity().SysObjectID == nil {
		t.Fatalf("identity = %+v", reader.Identity())
	}
	device.leak = []snmp.PDU{snmp.IntPDU("1.3.6.1.4.1.11.2.3.1", 1)}
	result, _ = reader.Walk(snmp.WalkRequest{Root: "1.3.6.1.2.1.43"})
	for _, v := range result.Values {
		if v.OID == "1.3.6.1.4.1.11.2.3.1" {
			t.Fatal("a binding outside the requested root is dropped")
		}
	}
}

func TestEvidenceReadsTheManufacturerBranchOnlyAfterPrinterMIBAnswers(t *testing.T) {
	seeded := Options{Mode: Audit, Seed: Identity{SysObjectID: MustOID("1.3.6.1.4.1.367.1.1"), Printer: true}, EnterpriseSubtree: true}
	counters := "1.3.6.1.4.1.367.3.2.1.2.19.5.1"
	noPrinterMIB := &fakeSession{pdus: []snmp.PDU{
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.367.1.1"),
		snmp.IntPDU(counters+".9.1", 123456),
	}}
	reader := NewGuard(noPrinterMIB, seeded).Evidence(false)
	_, _ = reader.Walk(snmp.WalkRequest{Root: "1.3.6.1.2.1.43"})
	if _, err := reader.Walk(snmp.WalkRequest{Root: counters}); !errors.Is(err, ErrOutsideBoundary) {
		t.Fatalf("a registered printer without a Printer-MIB answer must not reach its manufacturer branch: %v", err)
	}
	if reader.Identity().Printer || len(reader.EnterpriseRoots()) != 0 {
		t.Fatalf("identity = %+v roots %+v", reader.Identity(), reader.EnterpriseRoots())
	}
	resumed := NewGuard(noPrinterMIB, seeded).Evidence(true)
	if result, err := resumed.Walk(snmp.WalkRequest{Root: counters}); err != nil || len(result.Values) != 1 {
		t.Fatalf("a survey resumed after an earlier pass proved Printer-MIB reads the branch: %+v, %v", result, err)
	}
	answering := NewGuard(ricohDevice(), Options{Mode: Audit, Seed: Identity{SysObjectID: MustOID("1.3.6.1.4.1.367.1.1")}, EnterpriseSubtree: true}).Evidence(false)
	if _, err := answering.Walk(snmp.WalkRequest{Root: "1.3.6.1.2.1.43"}); err != nil {
		t.Fatal(err)
	}
	if result, err := answering.Walk(snmp.WalkRequest{Root: counters}); err != nil || len(result.Values) != 1 || !answering.Identity().Printer {
		t.Fatalf("after Printer-MIB answers the listed branch is read: %+v, %v", result, err)
	}
}

func TestEvidenceReadsOnlyTheListedBranchesOfTheManufacturersTree(t *testing.T) {
	ricoh := ricohDevice()
	ricoh.pdus = append(ricoh.pdus,
		snmp.StrPDU("1.3.6.1.4.1.367.3.2.1.6.1.1.4.0", "192.0.2.50"),
		snmp.StrPDU("1.3.6.1.4.1.367.3.2.1.7.1.1.1", "Kovacs Peter"),
	)
	reader := NewGuard(ricoh, Options{Mode: Audit, EnterpriseSubtree: true}).Evidence(false)
	_, _ = reader.Get([]string{"1.3.6.1.2.1.1.2.0"})
	_, _ = reader.Walk(snmp.WalkRequest{Root: "1.3.6.1.2.1.43"})
	for _, root := range []string{"1.3.6.1.4.1.367", "1.3.6.1.4.1.367.3.2.1", "1.3.6.1.4.1.367.3.2.1.7"} {
		if _, err := reader.Walk(snmp.WalkRequest{Root: root}); !errors.Is(err, ErrOutsideBoundary) {
			t.Errorf("walk %s outside the listed branches = %v", root, err)
		}
	}
	if values, err := reader.Get([]string{"1.3.6.1.4.1.367.3.2.1.6.1.1.4.0"}); !errors.Is(err, ErrOutsideBoundary) || len(values) != 0 {
		t.Errorf("get outside the listed branches = %+v, %v", values, err)
	}
	if result, err := reader.Walk(snmp.WalkRequest{Root: "1.3.6.1.4.1.367.3.2.1.2"}); err != nil || len(result.Values) != 1 {
		t.Fatalf("the listed counter branch is read: %+v, %v", result, err)
	}
	for _, request := range ricoh.requests {
		if strings.Contains(request, "367.3.2.1.6") || strings.Contains(request, "367.3.2.1.7") || strings.HasSuffix(request, " 1.3.6.1.4.1.367") {
			t.Errorf("the printer saw a request outside the listed branches: %s", request)
		}
	}
}
