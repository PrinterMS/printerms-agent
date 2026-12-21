package snmpfixture_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

func TestDecodeRejectsUnknownSensitiveField(t *testing.T) {
	raw := []byte(`{
		"schema_version":1,
		"id":"test-fixture",
		"evidence":{"level":"synthetic"},
		"device":{"manufacturer":"Kyocera","model":"Test","firmware":"1","serial":"SANITIZED-TEST"},
		"scalars":[],"walks":[],"community":"private"
	}`)

	_, err := snmpfixture.Decode(raw)

	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("Decode() error = %v, want unknown field rejection", err)
	}
}

func TestDecodeRejectsDuplicateJSONKeys(t *testing.T) {
	raw := []byte(`{
		"schema_version":1,
		"id":"first-id",
		"id":"second-id",
		"evidence":{"level":"synthetic"},
		"device":{"manufacturer":"Kyocera","model":"Test","firmware":"1","serial":"SANITIZED-TEST"},
		"scalars":[],"walks":[]
	}`)

	_, err := snmpfixture.Decode(raw)

	if err == nil || !strings.Contains(err.Error(), "duplicate object key") {
		t.Fatalf("Decode() error = %v, want duplicate-key rejection", err)
	}
}

func TestCertifiedFixtureRequiresIndependentReference(t *testing.T) {
	fixture := minimalFixture()
	fixture.Evidence = snmpfixture.Evidence{
		Level:                "certified",
		CapturedAt:           "2026-07-14T10:00:00Z",
		SanitizationReviewed: true,
	}
	fixture.Expected.Counter = &snmpfixture.ExpectedCounter{Total: int64Pointer(42)}

	err := fixture.Validate()

	if err == nil || !strings.Contains(err.Error(), "counter expectation requires") {
		t.Fatalf("Validate() error = %v, want independent reference rejection", err)
	}
}

func TestReplaySessionReturnsDefensiveCopies(t *testing.T) {
	fixture := minimalFixture()
	value := "printer"
	fixture.Scalars = []snmpfixture.Binding{{OID: snmp.OIDSysDescr, Type: "string", String: &value}}
	session, err := snmpfixture.NewSession(fixture)
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}

	first, _ := session.Get([]string{snmp.OIDSysDescr})
	first[0].Bytes[0] = 'X'
	second, _ := session.Get([]string{snmp.OIDSysDescr})

	if got := second[0].String(); got != "printer" {
		t.Fatalf("second Get() = %q, want printer", got)
	}
}

func TestRecorderRedactsKnownSerialAndEmitsDeterministicDraft(t *testing.T) {
	serial := "REAL-SERIAL-123"
	base := &stubSession{scalars: []snmp.PDU{
		snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, serial),
		snmp.StrPDU(snmp.OIDSysDescr, "Printer "+serial),
	}}
	recorder := snmpfixture.NewRecorder(base)
	_, _ = recorder.Get([]string{snmp.OIDPrtGeneralSerialNumber, snmp.OIDSysDescr})

	fixture := recorder.Fixture("capture-test", snmpfixture.Device{
		Manufacturer: "Test", Model: "Model", Firmware: "1", Serial: "SANITIZED-capture-test",
	}, time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC), serial)
	raw, err := json.Marshal(fixture)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	if strings.Contains(string(raw), serial) {
		t.Fatal("captured fixture retained the real serial")
	}
	if !strings.Contains(string(raw), "SANITIZED-capture-test") {
		t.Fatal("captured fixture did not replace the serial with its stable placeholder")
	}
	if err := fixture.Validate(); err != nil {
		t.Fatalf("captured draft Validate() error = %v", err)
	}
}

// ADR-0108
func TestRecorderPreservesLegacyBytesAsHex(t *testing.T) {
	base := &stubSession{scalars: []snmp.PDU{snmp.BytesPDU(snmp.OIDSysDescr, []byte{0xe9})}}
	recorder := snmpfixture.NewRecorder(base)
	_, _ = recorder.Get([]string{snmp.OIDSysDescr})

	fixture := recorder.Fixture("capture-bytes", snmpfixture.Device{
		Manufacturer: "Test", Model: "Model", Firmware: "1", Serial: "SANITIZED-capture-bytes",
	}, time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC))
	session, err := snmpfixture.NewSession(fixture)
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	pdus, err := session.Get([]string{snmp.OIDSysDescr})

	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if len(pdus) != 1 || len(pdus[0].Bytes) != 1 || pdus[0].Bytes[0] != 0xe9 {
		t.Fatalf("replayed bytes = %v, want [233]", pdus)
	}
}

// ADR-0108
func TestRecorderKeepsObjectIdentifierValues(t *testing.T) {
	base := &stubSession{scalars: []snmp.PDU{snmp.OIDPDU(snmp.OIDSysObjectID, ".1.3.6.1.4.1.11.2.3.9.1")}}
	recorder := snmpfixture.NewRecorder(base)
	_, _ = recorder.Get([]string{snmp.OIDSysObjectID})

	fixture := recorder.Fixture("capture-oid", snmpfixture.Device{
		Manufacturer: "HP", Model: "Model", Firmware: "1", Serial: "SANITIZED-capture-oid",
	}, time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC))
	session, err := snmpfixture.NewSession(fixture)
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	pdus, err := session.Get([]string{snmp.OIDSysObjectID})

	if binding := fixture.Scalars[0]; binding.Type != "oid" || *binding.String != "1.3.6.1.4.1.11.2.3.9.1" {
		t.Fatalf("recorded binding = %+v", binding)
	}
	if err != nil || len(pdus) != 1 || !pdus[0].IsOID || pdus[0].String() != "1.3.6.1.4.1.11.2.3.9.1" {
		t.Fatalf("replayed = %+v, %v", pdus, err)
	}
}

func TestFixtureRejectsMalformedOrIPv4ShapedObjectIdentifier(t *testing.T) {
	fixture := minimalFixture()
	for _, value := range []string{"192.168.1.20", "1.3.6.1 x", ""} {
		fixture.Scalars = []snmpfixture.Binding{{OID: snmp.OIDSysObjectID, Type: "oid", String: &value}}
		if err := fixture.Validate(); err == nil {
			t.Fatalf("Validate() accepted oid value %q", value)
		}
	}
}

func TestValidateNamesTheFirstInvalidFieldOnEveryRun(t *testing.T) {
	negativeCounters := minimalFixture()
	negativeCounters.Expected.Counter = &snmpfixture.ExpectedCounter{
		Total: int64Pointer(10), Mono: int64Pointer(-1), Scan: int64Pointer(-1),
	}
	longReferences := minimalFixture()
	longReferences.Evidence.TonerReferenceID = strings.Repeat("t", 201)
	longReferences.Evidence.ErrorReferenceID = strings.Repeat("e", 201)
	for _, tc := range []struct {
		name    string
		fixture snmpfixture.Fixture
		want    string
	}{
		{"counter", negativeCounters, "expected counter mono cannot be negative"},
		{"reference", longReferences, "toner_reference_id exceeds 200 bytes"},
	} {
		for range 100 {
			if err := tc.fixture.Validate(); err == nil || err.Error() != tc.want {
				t.Fatalf("%s: Validate() error = %v, want %q", tc.name, err, tc.want)
			}
		}
	}
}

func TestCertificationMatrixIgnoresSyntheticFixtures(t *testing.T) {
	fixture := minimalFixture()
	fixture.Expected.Counter = &snmpfixture.ExpectedCounter{Total: int64Pointer(42)}

	matrix, failures := snmpfixture.CertificationMatrix([]snmpfixture.Fixture{fixture})

	if len(failures) != 0 {
		t.Fatalf("CertificationMatrix() failures = %v", failures)
	}
	if len(matrix) != 0 {
		t.Fatalf("CertificationMatrix() = %v, want no certified coverage", matrix)
	}
}

func TestVerifyReplaysSignedFormatScalarDefinitionThroughProductionCollectors(t *testing.T) {
	fixture := scalarDefinitionFixture()

	failures := snmpfixture.Verify(fixture)

	for _, failure := range failures {
		t.Error(failure)
	}
}

func TestVerifyRejectsWrongVendorFaultKey(t *testing.T) {
	fixture := scalarDefinitionFixture()
	fixture.Expected.Errors.VendorFaults[0].Key = "wrong-source"

	failures := snmpfixture.Verify(fixture)

	if len(failures) == 0 || !strings.Contains(failures[0].Error(), "VendorFaults") {
		t.Fatalf("Verify() failures = %v, want a vendor fault key mismatch", failures)
	}
}

func TestVerifyFailuresPrintCounterAndTonerValues(t *testing.T) {
	fixture := scalarDefinitionFixture()
	fixture.Expected.Counter = &snmpfixture.ExpectedCounter{Total: int64Pointer(1), Mono: int64Pointer(7)}
	fixture.Expected.Toner.Supplies[0].Pct = nil
	fixture.Expected.Errors = nil

	failures := snmpfixture.Verify(fixture)

	got := make([]string, 0, len(failures))
	for _, failure := range failures {
		got = append(got, failure.Error())
	}
	want := []string{
		"counter = {Total:123456 Mono:<nil> Color:<nil> Scan:<nil>}, want {Total:1 Mono:7 Color:<nil> Scan:<nil>}",
		"toner = [{Description:Black Toner Color:black Pct:55 Status:ok}], want [{Description:Black Toner Color:black Pct:<nil> Status:ok}]",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Verify() failures =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestFixtureRejectsDuplicateVendorFaultKeys(t *testing.T) {
	fixture := scalarDefinitionFixture()
	fixture.Expected.Errors.VendorFaults = append(
		fixture.Expected.Errors.VendorFaults,
		fixture.Expected.Errors.VendorFaults[0],
	)

	err := fixture.Validate()

	if err == nil || !strings.Contains(err.Error(), "duplicate expected vendor fault key") {
		t.Fatalf("Validate() error = %v, want duplicate key rejection", err)
	}
}

func TestFixtureRejectsDefinitionThatDoesNotMatchRecordedIdentity(t *testing.T) {
	fixture := scalarDefinitionFixture()
	fixture.Definition.ModelPattern = `^Different Model$`

	err := fixture.Validate()

	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("Validate() error = %v, want definition mismatch", err)
	}
}

func TestCertificationMatrixRequiresMatchingActiveAndClearedFaultEvidence(t *testing.T) {
	active := certifiedErrorFixture("active")
	cleared := certifiedErrorFixture("cleared")

	activeOnly, activeFailures := snmpfixture.CertificationMatrix([]snmpfixture.Fixture{active})
	paired, pairedFailures := snmpfixture.CertificationMatrix([]snmpfixture.Fixture{active, cleared})

	if len(activeFailures) != 0 || len(pairedFailures) != 0 {
		t.Fatalf("CertificationMatrix() failures = active %v, paired %v", activeFailures, pairedFailures)
	}
	if len(activeOnly) != 1 || activeOnly[0].Errors {
		t.Fatalf("active-only matrix = %+v, want errors=false", activeOnly)
	}
	if len(paired) != 1 || !paired[0].Errors {
		t.Fatalf("paired matrix = %+v, want errors=true", paired)
	}
}

func minimalFixture() snmpfixture.Fixture {
	return snmpfixture.Fixture{
		SchemaVersion: snmpfixture.SchemaVersion,
		ID:            "test-fixture",
		Evidence:      snmpfixture.Evidence{Level: "synthetic"},
		Device: snmpfixture.Device{
			Manufacturer: "Kyocera",
			Model:        "Test",
			Firmware:     "1",
			Serial:       "SANITIZED-TEST",
		},
	}
}

func int64Pointer(value int64) *int64 { return &value }

func int16Pointer(value int16) *int16 { return &value }

func stringPointer(value string) *string { return &value }

func scalarDefinitionFixture() snmpfixture.Fixture {
	const (
		serialOID  = "1.3.6.1.4.1.55555.1.0"
		counterOID = "1.3.6.1.4.1.55555.2.0"
		tonerOID   = "1.3.6.1.4.1.55555.3.0"
		errorOID   = "1.3.6.1.4.1.55555.4.0"
	)
	definition := &modeldefs.Definition{
		ID: "acme-office-5000", Priority: 100, Manufacturer: "*", SysDescrPattern: `^ACME Office 5000$`,
		SysObjectIDPrefix: "1.3.6.1.4.1.55555", CounterStrategy: modeldefs.CounterStrategyScalarV1,
		TonerStrategy: modeldefs.TonerStrategyScalarV1, ErrorStrategy: modeldefs.ErrorStrategyScalarV1,
		SerialOIDs: []string{serialOID},
		ScalarCounter: &modeldefs.ScalarCounterDefinition{
			Metrics: []modeldefs.ScalarCounterMetric{{
				Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst,
				ValueType: modeldefs.ScalarValueInteger, OIDs: []string{counterOID},
			}},
		},
		ScalarToners: []modeldefs.ScalarTonerDefinition{{
			OID: tonerOID, Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger,
		}},
		ScalarErrors: []modeldefs.ScalarErrorDefinition{{
			Key: "engine-status", OID: errorOID,
			ValueType: modeldefs.ScalarValueString, ClearValues: []string{"ready", "0", ""},
		}},
	}
	return snmpfixture.Fixture{
		SchemaVersion: snmpfixture.SchemaVersion,
		ID:            "acme-office-5000-scalar",
		Evidence:      snmpfixture.Evidence{Level: "synthetic"},
		Device: snmpfixture.Device{
			Manufacturer: "ACME", Model: "ACME Office 5000", Firmware: "1.0", Serial: "SANITIZED-ACME-5000",
		},
		Definition: definition,
		Scalars: []snmpfixture.Binding{
			{OID: snmp.OIDSysObjectID, Type: "string", String: stringPointer("1.3.6.1.4.1.55555.9")},
			{OID: snmp.OIDSysDescr, Type: "string", String: stringPointer("ACME Office 5000")},
			{OID: snmp.OIDHrPrinterStatus, Type: "integer", Integer: int64Pointer(3)},
			{OID: serialOID, Type: "string", String: stringPointer("SANITIZED-ACME-5000")},
			{OID: counterOID, Type: "integer", Integer: int64Pointer(123456)},
			{OID: tonerOID, Type: "integer", Integer: int64Pointer(55)},
			{OID: errorOID, Type: "string", String: stringPointer("SC123 Service required")},
		},
		Expected: snmpfixture.Expected{
			Counter: &snmpfixture.ExpectedCounter{Total: int64Pointer(123456)},
			Toner: &snmpfixture.ExpectedToner{Supplies: []snmpfixture.ExpectedSupply{{
				Description: "Black Toner", Color: "black", Pct: int16Pointer(55), Status: "ok",
			}}},
			Errors: &snmpfixture.ExpectedErrors{
				Phase: "active", PrinterStatus: "idle", ErrorBits: []string{}, Alerts: []snmpfixture.ExpectedAlert{},
				VendorFaults: []snmpfixture.ExpectedVendorFault{{Key: "engine-status", Description: "SC123 Service required"}},
				ConsoleText:  "SC123 Service required",
			},
		},
	}
}

func certifiedErrorFixture(phase string) snmpfixture.Fixture {
	fixture := minimalFixture()
	fixture.ID = "fault-" + phase
	fixture.Evidence = snmpfixture.Evidence{
		Level:                "certified",
		CapturedAt:           "2026-07-14T10:00:00Z",
		SanitizationReviewed: true,
		ErrorReferenceID:     "lab-fault-001",
	}
	status := int64(3)
	fixture.Scalars = []snmpfixture.Binding{{OID: snmp.OIDHrPrinterStatus, Type: "integer", Integer: &status}}
	fixture.Walks = []snmpfixture.Walk{
		{Root: "1.3.6.1.2.1.43.11.1.1"},
		{Root: snmp.OIDPrtConsoleDisplayText},
		{Root: "1.3.6.1.2.1.43.18.1.1"},
	}
	fixture.Expected.Errors = &snmpfixture.ExpectedErrors{
		Phase: phase, PrinterStatus: "idle", ErrorBits: []string{}, Alerts: []snmpfixture.ExpectedAlert{},
	}
	if phase == "active" {
		fixture.Evidence.ErrorReference = "injected_fault"
		console := "C6000 Call service"
		fixture.Walks[1].Bindings = []snmpfixture.Binding{{OID: snmp.OIDPrtConsoleDisplayText + ".1.1", Type: "string", String: &console}}
		fixture.Expected.Errors.ConsoleText = console
	} else {
		fixture.Evidence.ErrorReference = "cleared_fault"
	}
	return fixture
}

type stubSession struct {
	scalars []snmp.PDU
}

func (s *stubSession) Get([]string) ([]snmp.PDU, error) { return s.scalars, nil }
func (s *stubSession) Walk(string) ([]snmp.PDU, error)  { return nil, nil }
func (s *stubSession) Close() error                     { return nil }
