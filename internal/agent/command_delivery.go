package agent

import (
	"context"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/commanddelivery"
)

func (a *Agent) deliveryInbox() *commanddelivery.Inbox {
	a.commandMu.Lock()
	defer a.commandMu.Unlock()
	if a.cfg == nil || a.cfg.DataDir == "" {
		return nil
	}
	if a.commandInbox == nil {
		a.commandInbox = commanddelivery.New(filepath.Join(a.cfg.DataDir, "command_delivery.json"))
	}
	return a.commandInbox
}

func (a *Agent) receiveCommandDelivery(ctx context.Context, remote client.RemoteConfig) {
	inbox := a.deliveryInbox()
	if inbox == nil {
		return
	}
	a.commandMu.Lock()
	if remote.ControlRequestedAt.Before(a.lastCommandResponse) {
		a.commandMu.Unlock()
		return
	}
	err := inbox.Accept(*remote.CommandDelivery)
	if err == nil {
		a.lastCommandResponse = remote.ControlRequestedAt
	}
	a.commandMu.Unlock()
	if err != nil {
		a.log.Error("cannot persist command delivery; acknowledgement withheld", slog.String("error", err.Error()))
		return
	}
	a.resumeCommandDelivery(ctx)
}

func (a *Agent) resumeCommandDelivery(ctx context.Context) {
	if ctx.Err() != nil || !a.steadyStateStarted.Load() || !a.commandRunning.CompareAndSwap(false, true) {
		return
	}
	a.commandWG.Add(1)
	go func() {
		defer a.commandWG.Done()
		defer a.commandRunning.Store(false)
		a.processCommandDelivery(ctx, a.executeDeliveredCommand)
	}()
}

func (a *Agent) processCommandDelivery(ctx context.Context, execute func(context.Context, string) bool) {
	inbox := a.deliveryInbox()
	if inbox == nil {
		return
	}
	id, commands, err := inbox.Pending()
	if err != nil {
		a.log.Error("cannot restore command delivery", slog.String("error", err.Error()))
		return
	}
	for _, command := range commands {
		if ctx.Err() != nil || !execute(ctx, command) {
			return
		}
		if err := inbox.Complete(id, command); err != nil {
			a.log.Error("cannot persist command completion; will retry", slog.String("error", err.Error()))
			return
		}
	}
}

// ADR-0076
func (a *Agent) executeDeliveredCommand(ctx context.Context, command string) bool {
	if a.currentRole() == roleStandby || ctx.Err() != nil {
		return false
	}
	work := a.workGate.Snapshot(time.Now())
	scope := a.workScopeRevision()
	if !a.runCommand(ctx, command) {
		return false
	}
	after := a.workGate.Snapshot(time.Now())
	return ctx.Err() == nil && a.currentRole() != roleStandby && after.Live &&
		after.Generation == work.Generation && after.Continuity == work.Continuity && scope == a.workScopeRevision()
}

// ADR-0076
func (a *Agent) runCommand(ctx context.Context, command string) bool {
	switch command {
	case commanddelivery.CommandSweep:
		return a.attemptDiscovery(ctx)
	case commanddelivery.CommandPollCounters:
		a.pollCountersNow(ctx)
	case commanddelivery.CommandPollSupplies:
		if a.currentRole() == roleStandby {
			return false
		}
		a.pollSuppliesFor(ctx, a.snapshotDevices(), true)
	case commanddelivery.CommandPollStatus:
		if a.currentRole() == roleStandby {
			return false
		}
		a.pollStatusFor(ctx, a.snapshotDevices(), true)
	default:
		return false
	}
	return true
}
