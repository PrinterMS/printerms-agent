package agent

import (
	"context"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/selfupdate"
)

func (a *Agent) envelopeProtocols() (updateManifest, modelDefinitions int) {
	if a.updateManifests != nil && a.updateManifests.Hybrid() {
		updateManifest = proto.HybridEnvelopeProtocol
	}
	if a.modelDefinitions != nil && a.modelDefinitions.Hybrid() {
		modelDefinitions = proto.HybridEnvelopeProtocol
	}
	return updateManifest, modelDefinitions
}

func (a *Agent) supportsSelfUpdate() bool {
	return a.cfg != nil && a.cfg.AllowsManagedUpdates() && !a.cfg.ImmutableRuntime() &&
		a.updateManifests != nil && a.updateStatus != nil && selfupdate.Ready(a.updatePlan)
}

// ADR-0074
func (a *Agent) requestRemoteUpdate(ctx context.Context, assignment *client.RemoteUpdate) {
	if assignment == nil {
		return
	}
	if a.updateRequests == nil {
		a.refreshUpdateManifest(ctx, assignment)
		return
	}
	select {
	case a.updateRequests <- *assignment:
	default:
	}
}

func (a *Agent) remoteUpdateLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case assignment := <-a.updateRequests:
			attemptCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			a.refreshUpdateManifest(attemptCtx, &assignment)
			cancel()
		}
	}
}

// ADR-0074
func (a *Agent) reportUpdateProgress(ctx context.Context) {
	progressCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	a.sendHeartbeatAttempt(progressCtx)
}
