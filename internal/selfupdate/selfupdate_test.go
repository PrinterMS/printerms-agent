package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMarkHealthyRequiresMatchingProbationAndWritesNoRawState(t *testing.T) {
	directory := t.TempDir()
	probation := []byte(`{"schema_version":1,"nonce":"0123456789abcdef0123456789abcdef","target_version":"1.4.0","manifest_sequence":42}`)
	if err := os.WriteFile(filepath.Join(directory, probationFileName), probation, 0o444); err != nil {
		t.Fatal(err)
	}
	if marked, err := MarkHealthy(directory, "1.3.0"); err == nil || marked {
		t.Fatalf("MarkHealthy(wrong version) = %v, %v", marked, err)
	}
	marked, err := MarkHealthy(directory, "1.4.0")
	if err != nil || !marked {
		t.Fatalf("MarkHealthy() = %v, %v", marked, err)
	}
	raw, err := os.ReadFile(filepath.Join(directory, healthyFileName))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema_version":1,"nonce":"0123456789abcdef0123456789abcdef","version":"1.4.0"}`
	if string(raw) != want {
		t.Fatalf("health acknowledgement = %s, want %s", raw, want)
	}
}

func TestMarkHealthyRejectsPreexistingMismatchedAcknowledgement(t *testing.T) {
	directory := t.TempDir()
	probation := []byte(`{"schema_version":1,"nonce":"0123456789abcdef0123456789abcdef","target_version":"1.4.0","manifest_sequence":42}`)
	if err := os.WriteFile(filepath.Join(directory, probationFileName), probation, 0o444); err != nil {
		t.Fatal(err)
	}
	wrong := []byte(`{"schema_version":1,"nonce":"ffffffffffffffffffffffffffffffff","version":"1.4.0"}`)
	if err := os.WriteFile(filepath.Join(directory, healthyFileName), wrong, 0o600); err != nil {
		t.Fatal(err)
	}
	if marked, err := MarkHealthy(directory, "1.4.0"); err == nil || marked {
		t.Fatalf("MarkHealthy() = %v, %v; want mismatch rejection", marked, err)
	}
}

func TestRollbackBlocksOnlyExactFailedAssignment(t *testing.T) {
	directory := t.TempDir()
	record := []byte(`{"schema_version":1,"target_version":"1.4.0","manifest_sequence":42}`)
	if err := os.WriteFile(filepath.Join(directory, rollbackFileName), record, 0o444); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		version string
		seq     uint64
		blocked bool
	}{
		{version: "1.4.0", seq: 42, blocked: true},
		{version: "1.4.1", seq: 43},
		{version: "1.4.0", seq: 43},
	} {
		blocked, err := RollbackBlocks(directory, test.version, test.seq)
		if err != nil || blocked != test.blocked {
			t.Fatalf("RollbackBlocks(%q, %d) = %v, %v", test.version, test.seq, blocked, err)
		}
	}
}

func TestValidatePlanRejectsProtectedOrRelativePaths(t *testing.T) {
	for _, plan := range []Plan{
		{BinaryPath: "relative", DataDir: "/var/lib/printerms-agent", TrustRootBase64: "root", CurrentVersion: "1.0.0"},
		{BinaryPath: "/usr/bin/printerms-agent", DataDir: "/var", TrustRootBase64: "root", CurrentVersion: "1.0.0"},
		{BinaryPath: "/usr/bin/printerms-agent", DataDir: "/var/lib/printerms-agent", CurrentVersion: "1.0.0"},
	} {
		if _, err := validatePlan(plan); err == nil {
			t.Fatalf("validatePlan(%+v) unexpectedly succeeded", plan)
		}
	}
}
