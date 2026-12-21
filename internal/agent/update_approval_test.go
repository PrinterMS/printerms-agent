package agent

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/updateapproval"
)

func (f *soakFixture) leaveApproval(version string, at time.Time) string {
	f.t.Helper()
	request, err := updateapproval.New(version, at)
	if err != nil {
		f.t.Fatal(err)
	}
	data, err := request.Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	path := filepath.Join(f.dataDir, updateapproval.FileName)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return path
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestLocalApprovalIsForwardedForTheWaitingRelease(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.approvalAgent()
	f.refresh(a)
	f.wantApprovalWait(a)
	path := f.leaveApproval("2.0.0", f.now)

	a.forwardUpdateApproval(context.Background())

	if len(f.transport.approvals) != 1 || strings.TrimSpace(f.transport.approvals[0]) != `{"target_version":"2.0.0","manifest_sequence":2}` {
		t.Fatalf("approvals = %q", f.transport.approvals)
	}
	if exists(path) {
		t.Fatal("a forwarded approval was kept")
	}
	f.assignment.ManualRequest = true
	f.now = f.now.Add(25 * time.Hour)
	f.refresh(a)
	if got := f.transport.downloads(); got != 1 {
		t.Fatalf("downloads after the approval = %d, want 1", got)
	}
}

func TestLocalApprovalWaitsForTheApprovalWait(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.approvalAgent()
	path := f.leaveApproval("2.0.0", f.now)
	a.forwardUpdateApproval(context.Background())
	if len(f.transport.approvals) != 0 || !exists(path) {
		t.Fatalf("approvals = %q, kept = %v", f.transport.approvals, exists(path))
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f.refresh(a)
	f.leaveApproval("2.1.0", f.now)
	a.forwardUpdateApproval(context.Background())
	if len(f.transport.approvals) != 0 || !exists(path) {
		t.Fatalf("another release: approvals = %q, kept = %v", f.transport.approvals, exists(path))
	}
}

func TestLocalApprovalThatCannotApplyIsDropped(t *testing.T) {
	for name, setup := range map[string]func(f *soakFixture, a *Agent){
		"automatic mode":  func(f *soakFixture, a *Agent) { a.cfg.Updates.Mode = config.UpdateModeAutomatic },
		"managed mode":    func(f *soakFixture, a *Agent) { a.cfg.Updates.Mode = config.UpdateModeManaged },
		"expired":         func(f *soakFixture, a *Agent) { f.now = f.now.Add(updateapproval.MaxAge + time.Minute) },
		"running version": func(f *soakFixture, a *Agent) { a.version = "2.0.0" },
		"suspended network": func(f *soakFixture, a *Agent) {
			f.transport.approvalStatus, f.transport.approvalCode = http.StatusConflict, problemUpdateSuspended
		},
		"not assigned": func(f *soakFixture, a *Agent) {
			f.transport.approvalStatus, f.transport.approvalCode = http.StatusConflict, problemUpdateNotAssigned
		},
		"invalid": func(f *soakFixture, a *Agent) { f.transport.approvalStatus = http.StatusUnprocessableEntity },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSoakFixture(t, -48*time.Hour)
			a := f.approvalAgent()
			f.refresh(a)
			path := f.leaveApproval("2.0.0", f.now)
			setup(f, a)
			a.forwardUpdateApproval(context.Background())
			if exists(path) {
				t.Fatal("the request was kept")
			}
		})
	}
	f := newSoakFixture(t, -48*time.Hour)
	a := f.approvalAgent()
	path := filepath.Join(f.dataDir, updateapproval.FileName)
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.forwardUpdateApproval(context.Background())
	if exists(path) {
		t.Fatal("an unreadable request was kept")
	}
}

func TestLocalApprovalIsRetriedAfterATransientFailure(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.approvalAgent()
	f.refresh(a)
	path := f.leaveApproval("2.0.0", f.now)
	f.transport.approvalStatus = http.StatusServiceUnavailable
	a.forwardUpdateApproval(context.Background())
	if len(f.transport.approvals) != 1 || !exists(path) {
		t.Fatalf("approvals = %q, kept = %v", f.transport.approvals, exists(path))
	}
	f.transport.approvalStatus = 0
	a.forwardUpdateApproval(context.Background())
	if len(f.transport.approvals) != 2 || exists(path) {
		t.Fatalf("retry: approvals = %q, kept = %v", f.transport.approvals, exists(path))
	}
}

func TestHeartbeatForwardsTheLocalApprovalFirst(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.approvalAgent()
	f.refresh(a)
	f.leaveApproval("2.0.0", f.now)
	f.transport.calls = nil
	a.sendHeartbeat(context.Background())
	if len(f.transport.calls) < 2 || f.transport.calls[0] != "/api/v1/dca/update-approval" || f.transport.calls[1] != "/api/v1/dca/telemetry" {
		t.Fatalf("calls = %q", f.transport.calls)
	}
}
