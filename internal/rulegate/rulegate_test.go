package rulegate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

func TestRepositoryRulesPassTheGate(t *testing.T) {
	if _, err := Check("../../modeldefs/definitions", "../snmp/testdata/corpus"); err != nil {
		t.Fatalf("committed model-definition rules fail the evidence gate:\n%v", err)
	}
}

func kyoceraRule() modeldefs.Definition {
	return modeldefs.Definition{
		ID:                "kyocera-taskalfa-3253ci-v1",
		Priority:          100,
		Manufacturer:      "Kyocera",
		ModelPattern:      "^TASKalfa 3253ci$",
		SysObjectIDPrefix: "1.3.6.1.4.1.1347",
		CounterStrategy:   "builtin:kyocera",
		TonerStrategy:     "builtin:standard",
		ErrorStrategy:     "builtin:standard",
	}
}

func capturedFixture(id, reference string, definition modeldefs.Definition) snmpfixture.Fixture {
	descr := "KYOCERA TASKalfa 3253ci"
	objectID := "1.3.6.1.4.1.1347.41"
	return snmpfixture.Fixture{
		SchemaVersion: snmpfixture.SchemaVersion,
		ID:            id,
		Evidence: snmpfixture.Evidence{
			Level: "captured", CapturedAt: "2026-10-01T10:00:00Z", CounterReferenceID: reference,
		},
		Device: snmpfixture.Device{
			Manufacturer: "Kyocera", Model: "TASKalfa 3253ci", Firmware: "2NL_2000.003", Serial: "SANITIZED-1",
		},
		Definition: &definition,
		Scalars: []snmpfixture.Binding{
			{OID: "1.3.6.1.2.1.1.1.0", Type: "string", String: &descr},
			{OID: "1.3.6.1.2.1.1.2.0", Type: "string", String: &objectID},
		},
	}
}

func writeJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func TestCheckRequiresCorroboratedEvidenceForTheExactRule(t *testing.T) {
	rule := kyoceraRule()
	changed := rule
	changed.Priority = 101
	cases := []struct {
		name     string
		ruleFile string
		fixtures []snmpfixture.Fixture
		wantErr  string
	}{
		{
			name:     "two devices",
			fixtures: []snmpfixture.Fixture{capturedFixture("cap-a", "ref-a", rule), capturedFixture("cap-b", "ref-b", rule)},
		},
		{
			name:     "no evidence",
			wantErr:  "has 0 certified, 0 captured",
			fixtures: nil,
		},
		{
			name:     "same device twice",
			wantErr:  "has 0 certified, 1 captured",
			fixtures: []snmpfixture.Fixture{capturedFixture("cap-a", "ref-a", rule), capturedFixture("cap-b", "ref-a", rule)},
		},
		{
			name:     "evidence for an older revision of the rule",
			wantErr:  "has 0 certified, 0 captured",
			fixtures: []snmpfixture.Fixture{capturedFixture("cap-a", "ref-a", changed), capturedFixture("cap-b", "ref-b", changed)},
		},
		{
			name:     "file name differs from id",
			ruleFile: "other-name.json",
			wantErr:  "file name must be kyocera-taskalfa-3253ci-v1.json",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules, corpus := t.TempDir(), t.TempDir()
			file := tc.ruleFile
			if file == "" {
				file = rule.ID + ".json"
			}
			writeJSON(t, filepath.Join(rules, file), rule)
			for _, fixture := range tc.fixtures {
				writeJSON(t, filepath.Join(corpus, fixture.ID+".json"), fixture)
			}

			results, err := Check(rules, corpus)

			if tc.wantErr == "" {
				if err != nil || len(results) != 1 || results[0].Captured != 2 {
					t.Fatalf("Check() = %+v, %v; want one rule with 2 captured devices", results, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Check() error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestCheckRejectsAnInvalidRuleBeforeLookingForEvidence(t *testing.T) {
	rules := t.TempDir()
	if err := os.WriteFile(filepath.Join(rules, "bad.json"), []byte(`{"id":"bad","priority":1,"unknown":true}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	_, err := Check(rules, t.TempDir())

	if err == nil || !strings.Contains(err.Error(), "bad.json") {
		t.Fatalf("Check() error = %v, want strict decode failure", err)
	}
}

func TestCheckAcceptsAnEmptyRuleSet(t *testing.T) {
	results, err := Check(t.TempDir(), t.TempDir())
	if err != nil || len(results) != 0 {
		t.Fatalf("Check(empty) = %v, %v", results, err)
	}
}
