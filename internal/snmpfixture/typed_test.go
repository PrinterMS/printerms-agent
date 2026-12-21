package snmpfixture

import (
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestFixtureSessionsAnswerTypedWalksOverTheWholeRecordedMIB(t *testing.T) {
	fixture, err := Load("../snmp/testdata/corpus/kyocera_taskalfa_3253ci_synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewSession(fixture)
	if err != nil {
		t.Fatal(err)
	}
	result, err := session.WalkTyped(snmp.WalkRequest{Root: "1.3.6.1.2.1.43"})
	if err != nil || !result.Complete || len(result.Values) == 0 {
		t.Fatalf("result = %+v, %v", result, err)
	}
	untyped, _ := session.Walk("1.3.6.1.2.1.43")
	if len(untyped) != 0 {
		t.Fatal("the untyped walk keeps answering only the recorded roots")
	}
	values, err := session.GetTyped([]string{"1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.99.0"})
	if err != nil || len(values) != 1 || values[0].OID != "1.3.6.1.2.1.1.2.0" {
		t.Fatalf("values = %+v, %v", values, err)
	}
}
