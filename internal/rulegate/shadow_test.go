package rulegate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryShadowRulesCompile(t *testing.T) {
	if _, err := CheckShadow("../../modeldefs/shadow", "../../modeldefs/definitions"); err != nil {
		t.Fatalf("committed shadow rules fail the gate:\n%v", err)
	}
}

func TestCheckShadowNeedsNoEvidenceButRejectsActiveIDsAndInvalidRules(t *testing.T) {
	shadow, active := t.TempDir(), t.TempDir()
	trial := kyoceraRule()
	trial.ID = "kyocera-taskalfa-3253ci-trial"
	writeJSON(t, filepath.Join(shadow, trial.ID+".json"), trial)

	ids, err := CheckShadow(shadow, active)
	if err != nil || len(ids) != 1 || ids[0] != trial.ID {
		t.Fatalf("CheckShadow(trial without evidence) = %v, %v", ids, err)
	}

	activeRule := trial
	writeJSON(t, filepath.Join(active, activeRule.ID+".json"), activeRule)
	if _, err := CheckShadow(shadow, active); err == nil || !strings.Contains(err.Error(), "already an active rule") {
		t.Fatalf("CheckShadow(reused id) error = %v", err)
	}

	if err := os.WriteFile(filepath.Join(shadow, "broken.json"), []byte(`{"id":"broken","unknown":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckShadow(shadow, t.TempDir()); err == nil {
		t.Fatal("CheckShadow accepted an invalid trial rule")
	}
	if ids, err := CheckShadow(t.TempDir(), active); err != nil || ids != nil {
		t.Fatalf("CheckShadow(empty) = %v, %v", ids, err)
	}
}
