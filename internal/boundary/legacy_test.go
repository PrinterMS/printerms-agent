package boundary_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

func legacyRead(sess snmp.Session, manufacturer string) []byte {
	baseline, baselineErr := snmp.CollectBaseline(sess)
	counters, countersErr := snmp.CollectCounters(sess)
	vendor, vendorOK := snmp.CollectVendorCounters(sess, manufacturer)
	marker, markerErr := snmp.CollectMarkerCounter(sess)
	supplies, suppliesErr := snmp.CollectSuppliesFor(sess, manufacturer)
	status, statusErr := snmp.CollectStatus(sess)
	alerts, alertsCollected, alertsErr := snmp.CollectAlerts(sess)
	console, consoleErr := snmp.CollectConsoleText(sess)
	encoded, err := json.Marshal([]any{
		baseline, errText(baselineErr), counters, errText(countersErr), vendor, vendorOK, marker, errText(markerErr),
		supplies, errText(suppliesErr), status, errText(statusErr), alerts, alertsCollected, errText(alertsErr),
		console, errText(consoleErr), snmp.CollectStandardSerial(sess),
	})
	if err != nil {
		panic(err)
	}
	return encoded
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestAuditGuardKeepsEveryLegacyReadByteIdentical(t *testing.T) {
	paths, err := filepath.Glob("../snmp/testdata/corpus/*.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("corpus = %v, %v", paths, err)
	}
	for _, path := range paths {
		fixture, err := snmpfixture.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := snmpfixture.NewSession(fixture)
		if err != nil {
			t.Fatal(err)
		}
		want := legacyRead(plain, fixture.Device.Manufacturer)
		for _, enterprise := range []bool{true, false} {
			session, err := snmpfixture.NewSession(fixture)
			if err != nil {
				t.Fatal(err)
			}
			guard := boundary.NewGuard(session, boundary.Options{Mode: boundary.Audit, EnterpriseSubtree: enterprise, Observe: func(boundary.Event) {}})
			if got := legacyRead(guard, fixture.Device.Manufacturer); !bytes.Equal(got, want) {
				t.Fatalf("%s (enterprise %v): the audit guard changed a legacy read\n got %s\nwant %s", filepath.Base(path), enterprise, got, want)
			}
			if guard.Counts().Requests == 0 {
				t.Fatalf("%s: the guard saw no request", filepath.Base(path))
			}
		}
	}
}
