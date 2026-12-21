package selfremove

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStagedCleanupCommitIsIdempotent(t *testing.T) {
	calls := 0
	staged := &StagedCleanup{commit: func() error { calls++; return nil }, helperStopsProcess: true}
	if err := staged.Commit(); err != nil {
		t.Fatalf("first Commit: %v", err)
	}
	if err := staged.Commit(); err != nil {
		t.Fatalf("second Commit: %v", err)
	}
	if calls != 1 || !staged.HelperStopsProcess() {
		t.Fatalf("commit calls=%d helperStops=%t", calls, staged.HelperStopsProcess())
	}
}

func TestValidatePlanAcceptsDedicatedAbsolutePaths(t *testing.T) {
	base := t.TempDir()
	p := Plan{
		BinaryPath: filepath.Join(base, "bin", "printerms-agent"),
		ConfigPath: filepath.Join(base, "config", "agent.json"),
		DataDir:    filepath.Join(base, "state"),
	}

	got, err := validatePlan(p)
	if err != nil {
		t.Fatalf("validatePlan: %v", err)
	}
	if got != p {
		t.Fatalf("validated plan = %+v, want %+v", got, p)
	}
}

func TestValidatePlanRejectsDangerousDeletionBoundaries(t *testing.T) {
	base := t.TempDir()
	validBinary := filepath.Join(base, "printerms-agent")
	volumeRoot := filepath.VolumeName(base) + string(filepath.Separator)
	cases := []struct {
		name string
		plan Plan
	}{
		{"missing binary", Plan{DataDir: filepath.Join(base, "state")}},
		{"relative binary", Plan{BinaryPath: "printerms-agent", DataDir: filepath.Join(base, "state")}},
		{"filesystem root data", Plan{BinaryPath: validBinary, DataDir: volumeRoot}},
		{"line break injection", Plan{BinaryPath: validBinary, DataDir: filepath.Join(base, "state") + "\nrm-anything"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validatePlan(tc.plan); err == nil {
				t.Fatalf("validatePlan(%+v) unexpectedly succeeded", tc.plan)
			}
		})
	}
}

func TestValidatePlanRejectsCurrentHomeDirectory(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("resolve home directory: %v", err)
	}
	_, err = validatePlan(Plan{BinaryPath: filepath.Join(t.TempDir(), "printerms-agent"), DataDir: home})
	if err == nil || !strings.Contains(err.Error(), "protected data directory") {
		t.Fatalf("home data directory error = %v, want protected-path rejection", err)
	}
}

func TestValidatePlanRejectsSystemTemporaryDirectory(t *testing.T) {
	_, err := validatePlan(Plan{
		BinaryPath: filepath.Join(t.TempDir(), "printerms-agent"),
		DataDir:    os.TempDir(),
	})
	if err == nil || !strings.Contains(err.Error(), "protected data directory") {
		t.Fatalf("temporary-directory error = %v, want protected-path rejection", err)
	}
}
