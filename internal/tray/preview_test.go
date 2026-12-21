//go:build traydev

package tray

import (
	"testing"
	"time"
)

func TestPreviewSnapshotsShowTheirCondition(t *testing.T) {
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	want := map[string]Condition{
		"notinstalled": ConditionNotInstalled, "stopped": ConditionStopped, "starting": ConditionStarting,
		"nostatus": ConditionNoStatus, "active": ConditionActive, "standby": ConditionStandby,
		"connecting": ConditionConnecting, "disconnected": ConditionDisconnected, "unauthorized": ConditionUnauthorized,
		"restricted": ConditionActive, "update-approval": ConditionActive, "update-managed": ConditionActive, "update-soak": ConditionActive,
		"update-installing": ConditionActive, "update-failed": ConditionActive,
	}
	if len(previewStates) != len(want) {
		t.Fatalf("%d preview states, want %d", len(previewStates), len(want))
	}
	for state := range previewStates {
		snapshot, ok := PreviewSnapshot(state, now)
		if !ok {
			t.Fatalf("%s: no snapshot", state)
		}
		if got := Evaluate(snapshot); got != want[state] {
			t.Errorf("%s: condition %v, want %v", state, got, want[state])
		}
		if snapshot.Status != nil {
			if err := snapshot.Status.Validate(); err != nil {
				t.Errorf("%s: invalid status: %v", state, err)
			}
		}
	}
	if _, ok := PreviewSnapshot("nope", now); ok {
		t.Fatal("an unknown state returned a snapshot")
	}
	snapshot, _ := PreviewSnapshot("update-approval", now)
	if view := NewPresenter("hu").View(snapshot, "IRODA-PC"); len(view.Info) < 4 {
		t.Fatalf("update-approval menu lines = %q", view.Info)
	}
}
