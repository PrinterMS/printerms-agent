package agentupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDetailApprovalRequiredIsAHeartbeatDetailOnly(t *testing.T) {
	if DetailApprovalRequired != "approval_required" {
		t.Fatalf("DetailApprovalRequired = %q, want %q", DetailApprovalRequired, "approval_required")
	}
	store := NewStatusStore(filepath.Join(t.TempDir(), "update-status.json"), nil)
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"blocked_by_policy without a code": func() error {
			return store.SetDetailed(StateBlockedByPolicy, "2.0.0", 2, "", DetailApprovalRequired)
		},
		"failed with a code": func() error {
			return store.SetDetailed(StateFailed, "2.0.0", 2, FailureArtifactDownload, DetailApprovalRequired)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err == nil {
				t.Fatal("the persisted status accepted approval_required")
			}
			if current := store.Current(); current != nil {
				t.Fatalf("a rejected write is visible: %+v", current)
			}
		})
	}
}

func TestSetTransientShowsAnApprovalWaitWithoutTouchingDisk(t *testing.T) {
	now := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "update-status.json")
	store := NewStatusStore(path, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(StateManifestVerified, "2.0.0", 2, ""); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SetTransient(StateBlockedByPolicy, "2.0.0", 2, DetailApprovalRequired, nil); err != nil {
		t.Fatalf("SetTransient(blocked_by_policy, approval_required) = %v", err)
	}
	current := store.Current()
	if current == nil || current.State != StateBlockedByPolicy || current.FailureDetail != DetailApprovalRequired ||
		current.FailureCode != "" || current.NotBefore != nil || current.TargetVersion != "2.0.0" || current.ManifestSequence != 2 {
		t.Fatalf("Current() during the approval wait = %+v", current)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("the approval wait was persisted:\n before=%s\n after=%s", before, after)
	}
	if strings.Contains(string(after), "approval_required") || strings.Contains(string(after), "blocked_by_policy") {
		t.Fatalf("status file mentions the approval wait: %s", after)
	}

	reloaded := NewStatusStore(path, func() time.Time { return now })
	if err := reloaded.Load(); err != nil {
		t.Fatalf("status file written around an approval wait does not reload: %v", err)
	}
	if got := reloaded.Current(); got == nil || got.State != StateManifestVerified || got.FailureDetail != "" {
		t.Fatalf("approval wait leaked through a restart: %+v", got)
	}

	if err := store.Set(StateCandidateStaged, "2.0.0", 2, ""); err != nil {
		t.Fatal(err)
	}
	if got := store.Current(); got == nil || got.State != StateCandidateStaged || got.FailureDetail != "" {
		t.Fatalf("overlay survived a real transition: %+v", got)
	}
}

func TestSetTransientApprovalWaitWorksWithoutAPersistedStatusAndKeepsItsTimestamp(t *testing.T) {
	now := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "update-status.json")
	store := NewStatusStore(path, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetTransient(StateBlockedByPolicy, "2.0.0", 2, DetailApprovalRequired, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("an approval wait created the status file: %v", err)
	}
	first := store.Current()
	now = now.Add(3 * time.Hour)
	if err := store.SetTransient(StateBlockedByPolicy, "2.0.0", 2, DetailApprovalRequired, nil); err != nil {
		t.Fatal(err)
	}
	if replay := store.Current(); replay == nil || first == nil || replay.UpdatedAt != first.UpdatedAt || !replay.Equal(*first) {
		t.Fatalf("a replayed approval wait moved: first=%+v replay=%+v", first, replay)
	}
}

func TestSetTransientRejectsOtherBlockedByPolicyDetails(t *testing.T) {
	store := NewStatusStore(filepath.Join(t.TempDir(), "update-status.json"), nil)
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	notBefore := time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC)
	for name, call := range map[string]func() error{
		"blocked_by_policy with a failure detail": func() error {
			return store.SetTransient(StateBlockedByPolicy, "2.0.0", 2, DetailDNS, nil)
		},
		"blocked_by_policy with free text": func() error {
			return store.SetTransient(StateBlockedByPolicy, "2.0.0", 2, "waiting for Anna", nil)
		},
		"blocked_by_policy with a deadline": func() error {
			return store.SetTransient(StateBlockedByPolicy, "2.0.0", 2, DetailApprovalRequired, &notBefore)
		},
		"approval detail on a persisted state": func() error {
			return store.SetTransient(StateManifestVerified, "2.0.0", 2, DetailApprovalRequired, nil)
		},
		"approval detail on a soak wait": func() error {
			return store.SetTransient(StateSoakWaiting, "2.0.0", 2, DetailApprovalRequired, &notBefore)
		},
		"approval wait with an invalid version": func() error {
			return store.SetTransient(StateBlockedByPolicy, "v2.0", 2, DetailApprovalRequired, nil)
		},
		"approval wait with a zero sequence": func() error {
			return store.SetTransient(StateBlockedByPolicy, "2.0.0", 0, DetailApprovalRequired, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err == nil {
				t.Fatal("SetTransient accepted it")
			}
			if current := store.Current(); current != nil {
				t.Fatalf("a rejected overlay is visible: %+v", current)
			}
		})
	}
}
