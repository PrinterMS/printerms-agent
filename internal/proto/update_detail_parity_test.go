package proto

import (
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

func TestUpdateFailureDetailsMatchAgentUpdate(t *testing.T) {
	produced := []string{
		agentupdate.DetailDNS, agentupdate.DetailConnect, agentupdate.DetailTLS, agentupdate.DetailProxy,
		agentupdate.DetailProxyAuth, agentupdate.DetailHTTP403, agentupdate.DetailHTTP404, agentupdate.DetailHTTP5xx,
		agentupdate.DetailHTTPOther, agentupdate.DetailTimeout, agentupdate.DetailRedirectRefused, agentupdate.DetailSize,
		agentupdate.DetailSHA256, agentupdate.DetailDiskFull, agentupdate.DetailAccessDenied, agentupdate.DetailFileLocked,
		agentupdate.DetailServiceStop, agentupdate.DetailHelperMissing, agentupdate.DetailHelperTimeout,
		agentupdate.DetailHelperRejected, agentupdate.DetailSignature, agentupdate.DetailOther,
	}
	for _, detail := range produced {
		if !validUpdateFailureDetails[detail] || !agentupdate.ValidFailureDetail(detail) {
			t.Fatalf("detail %q is missing from an allowlist", detail)
		}
	}
	if len(validUpdateFailureDetails) != len(produced) {
		t.Fatalf("wire allowlist has %d details, want %d", len(validUpdateFailureDetails), len(produced))
	}

	base := AgentUpdateHealth{State: "failed", TargetVersion: "1.9.0", ManifestSequence: 8, FailureCode: "install"}
	for _, test := range []struct {
		name   string
		mutate func(*AgentUpdateHealth)
		ok     bool
	}{
		{"detail", func(u *AgentUpdateHealth) { u.FailureDetail = "file_locked" }, true},
		{"no detail", func(*AgentUpdateHealth) {}, true},
		{"unknown detail", func(u *AgentUpdateHealth) { u.FailureDetail = `C:\path` }, false},
		{"detail without code", func(u *AgentUpdateHealth) { u.State, u.FailureCode, u.FailureDetail = "installing", "", "dns" }, false},
	} {
		update := base
		test.mutate(&update)
		if err := validateAgentUpdateHealth(&update); (err == nil) != test.ok {
			t.Fatalf("%s: validateAgentUpdateHealth() = %v, want ok=%v", test.name, err, test.ok)
		}
	}
}
