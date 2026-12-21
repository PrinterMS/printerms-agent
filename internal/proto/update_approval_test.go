package proto

import "testing"

func updateHeartbeat(update AgentUpdateHealth) TelemetryBatch {
	return TelemetryBatch{BatchID: "update-heartbeat", Kind: KindHeartbeat, Health: &AgentHealth{Update: &update}}
}

func TestValidateApprovalRequiredHeartbeat(t *testing.T) {
	valid := updateHeartbeat(AgentUpdateHealth{
		State: "blocked_by_policy", TargetVersion: "2.0.0", ManifestSequence: 2, FailureDetail: "approval_required",
	})
	if err := valid.Validate(); err != nil {
		t.Fatalf("approval_required heartbeat rejected: %v", err)
	}
	managed := updateHeartbeat(AgentUpdateHealth{State: "blocked_by_policy", TargetVersion: "2.0.0", ManifestSequence: 2})
	if err := managed.Validate(); err != nil {
		t.Fatalf("plain blocked_by_policy rejected: %v", err)
	}
}

func TestValidateRejectsMisplacedApprovalRequired(t *testing.T) {
	for name, update := range map[string]AgentUpdateHealth{
		"on failed with a code":         {State: "failed", TargetVersion: "2.0.0", ManifestSequence: 2, FailureCode: "install", FailureDetail: "approval_required"},
		"on failed without a code":      {State: "failed", TargetVersion: "2.0.0", ManifestSequence: 2, FailureDetail: "approval_required"},
		"on installing":                 {State: "installing", TargetVersion: "2.0.0", ManifestSequence: 2, FailureDetail: "approval_required"},
		"on soak_waiting":               {State: "soak_waiting", TargetVersion: "2.0.0", ManifestSequence: 2, FailureDetail: "approval_required"},
		"on manifest_verified":          {State: "manifest_verified", TargetVersion: "2.0.0", ManifestSequence: 2, FailureDetail: "approval_required"},
		"blocked_by_policy with a code": {State: "blocked_by_policy", TargetVersion: "2.0.0", ManifestSequence: 2, FailureCode: "install", FailureDetail: "approval_required"},
	} {
		t.Run(name, func(t *testing.T) {
			batch := updateHeartbeat(update)
			if err := batch.Validate(); err == nil {
				t.Fatalf("accepted %+v", update)
			}
		})
	}
}

func TestValidateOtherDetailsStillNeedAFailureCode(t *testing.T) {
	for name, update := range map[string]AgentUpdateHealth{
		"blocked_by_policy with dns and no code": {State: "blocked_by_policy", TargetVersion: "2.0.0", ManifestSequence: 2, FailureDetail: "dns"},
		"blocked_by_policy with free text":       {State: "blocked_by_policy", TargetVersion: "2.0.0", ManifestSequence: 2, FailureDetail: "waiting for Anna"},
		"failed with an unknown detail":          {State: "failed", TargetVersion: "2.0.0", ManifestSequence: 2, FailureCode: "install", FailureDetail: "bogus"},
	} {
		t.Run(name, func(t *testing.T) {
			batch := updateHeartbeat(update)
			if err := batch.Validate(); err == nil {
				t.Fatalf("accepted %+v", update)
			}
		})
	}
	failed := updateHeartbeat(AgentUpdateHealth{
		State: "failed", TargetVersion: "2.0.0", ManifestSequence: 2, FailureCode: "artifact_download", FailureDetail: "dns",
	})
	if err := failed.Validate(); err != nil {
		t.Fatalf("a failure with its allowlisted detail was rejected: %v", err)
	}
}
