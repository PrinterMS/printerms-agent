package agent

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/updateapproval"
)

const (
	// ADR-0092
	problemUpdateSuspended = "dca_update_suspended"
	// ADR-0092
	problemUpdateNotAssigned = "dca_update_not_assigned"
)

// ADR-0092
func (a *Agent) forwardUpdateApproval(ctx context.Context) {
	if a.cfg == nil || a.cfg.DataDir == "" {
		return
	}
	path := filepath.Join(a.cfg.DataDir, updateapproval.FileName)
	data, err := atomicfile.ReadBounded(path, updateapproval.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	drop := func(message string, attrs ...any) {
		a.log.Warn(message, attrs...)
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			a.log.Error("remove local update approval", slog.String("error", removeErr.Error()))
		}
	}
	if err != nil {
		drop("local update approval unreadable; dropped", slog.String("error", err.Error()))
		return
	}
	request, err := updateapproval.Decode(data, a.updateClock())
	if err != nil {
		drop("local update approval invalid or expired; dropped", slog.String("error", err.Error()))
		return
	}
	if !a.cfg.RequiresApproval() {
		drop("local update approval ignored: this computer's update mode is not approval",
			slog.String("update_mode", a.cfg.UpdateMode()))
		return
	}
	if newer, err := agentupdate.IsNewerVersion(a.version, request.TargetVersion); err != nil || !newer {
		drop("local update approval names no newer release; dropped", slog.String("target_version", request.TargetVersion))
		return
	}
	var waiting *agentupdate.Status
	if a.updateStatus != nil {
		waiting = a.updateStatus.Current()
	}
	if !isApprovalWait(waiting) || waiting.TargetVersion != request.TargetVersion {
		return
	}
	err = a.client.ApproveUpdate(ctx, request.TargetVersion, waiting.ManifestSequence)
	switch code := client.ProblemCode(err); {
	case err == nil:
		a.log.Info("local update approval forwarded; the release installs once its security soak ends",
			slog.String("target_version", request.TargetVersion))
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			a.log.Error("remove forwarded local update approval", slog.String("error", removeErr.Error()))
		}
	case code == problemUpdateSuspended || code == problemUpdateNotAssigned || errors.Is(err, client.ErrRejected):
		drop("server refused the local update approval; dropped", slog.String("target_version", request.TargetVersion),
			slog.String("reason", code))
	default:
		a.log.Warn("local update approval not forwarded yet; retrying with the next heartbeat",
			slog.String("error", err.Error()))
	}
}
