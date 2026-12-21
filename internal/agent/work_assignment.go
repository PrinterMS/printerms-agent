package agent

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/client"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/worklease"
)

const workLeaseMarker = "work_assignment_required"

type workScope struct {
	cidrs    []string
	revision uint64
}

// ADR-0094
func (a *Agent) restoreWorkRequirement() {
	if a.cfg == nil || a.cfg.DataDir == "" {
		return
	}
	raw, err := atomicfile.ReadBounded(filepath.Join(a.cfg.DataDir, workLeaseMarker), 16)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	a.workGate.Require()
	if err == nil && string(raw) == "1\n" {
		a.workLeaseDurable.Store(true)
	}
}

// ADR-0094
func (a *Agent) applyWorkAssignment(remote client.RemoteConfig) bool {
	if !remote.WorkAssignmentRequired && remote.WorkAssignment == nil {
		return false
	}
	a.workPolicyMu.Lock()
	defer a.workPolicyMu.Unlock()
	wasRequired := a.workGate.Snapshot(time.Now()).Required
	a.workGate.Require()
	if !a.workLeaseDurable.Load() {
		if a.cfg == nil || a.cfg.DataDir == "" {
			return !wasRequired
		}
		err := a.cfg.SaveAgentRole(roleStandby)
		if err == nil {
			err = atomicfile.WritePrivate(filepath.Join(a.cfg.DataDir, workLeaseMarker), []byte("1\n"))
		}
		if err != nil {
			a.log.Error("cannot persist managed work requirement; printer work paused", slog.String("error", err.Error()))
			return !wasRequired
		}
		a.workLeaseDurable.Store(true)
	}
	if remote.WorkAssignment == nil {
		return !wasRequired
	}
	changed, err := a.workGate.Apply(*remote.WorkAssignment, remote.ControlRequestedAt, time.Now())
	if err != nil {
		a.log.Warn("work assignment not usable", slog.String("error", err.Error()))
	}
	return !wasRequired || changed
}

// ADR-0094
func (a *Agent) rememberWorkScope(cidrs []string) bool {
	previous := a.workScopes.Load()
	if previous != nil && slices.Equal(previous.cidrs, cidrs) {
		return false
	}
	if previous == nil && len(cidrs) == 0 {
		return false
	}
	revision := uint64(1)
	if previous != nil {
		revision = previous.revision + 1
	}
	a.workScopes.Store(&workScope{cidrs: slices.Clone(cidrs), revision: revision})
	a.workGate.CancelOperations()
	return true
}

func (a *Agent) workScopeRevision() uint64 {
	if scope := a.workScopes.Load(); scope != nil {
		return scope.revision
	}
	return 0
}

func (a *Agent) targetInWorkScope(target printeripp.Target) bool {
	if !a.workGate.Snapshot(time.Now()).Required || target.IsIPPUSB() {
		return true
	}
	scope := a.workScopes.Load()
	if scope == nil || len(scope.cidrs) == 0 {
		return false
	}
	ip, err := netip.ParseAddr(target.Host)
	if err != nil {
		return false
	}
	ip = ip.Unmap().WithZone("")
	for _, raw := range scope.cidrs {
		if address, err := netip.ParseAddr(raw); err == nil && address.Unmap().WithZone("") == ip {
			return true
		}
		if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// ADR-0094
func (a *Agent) beginTargetWork(ctx context.Context, target printeripp.Target) (context.Context, context.CancelFunc, error) {
	scope := a.effectiveScope.Load()
	if !target.IsIPPUSB() && !hostInScope(scope, target.Host) {
		return nil, nil, errOutsideEffectiveScope
	}
	revision := a.workScopeRevision()
	if !a.targetInWorkScope(target) {
		return nil, nil, worklease.ErrNoLease
	}
	bounded, cancel, err := a.workGate.Begin(ctx, target.Host, target.IsIPPUSB(), time.Now())
	if err != nil {
		return bounded, cancel, err
	}
	if revision != a.workScopeRevision() {
		cancel()
		return nil, nil, worklease.ErrNoLease
	}
	if current := a.effectiveScope.Load(); current != scope && !target.IsIPPUSB() && !hostInScope(current, target.Host) {
		cancel()
		return nil, nil, errOutsideEffectiveScope
	}
	return bounded, cancel, nil
}

// ADR-0094
func (a *Agent) ownsTarget(target printeripp.Target) bool {
	return a.targetInEffectiveScope(target) && a.targetInWorkScope(target) &&
		a.workGate.Allows(target.Host, target.IsIPPUSB(), time.Now())
}

// ADR-0094
func (a *Agent) beginDeviceWork(ctx context.Context, d *device) (context.Context, context.CancelFunc, error) {
	return a.beginTargetWork(ctx, d.effectiveIPPTarget())
}
