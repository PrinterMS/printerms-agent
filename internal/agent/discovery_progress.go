package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
)

const discoveryProgressFile = "discovery_progress.json"

// ADR-0586
type discoveryCheckpoint struct {
	Scope string `json:"scope"`
	Next  uint64 `json:"next"`
}

type discoveryWindow struct {
	workGeneration int64
	workContinuity uint64
	scopeRevision  uint64
	hosts          []string
	plan           discovery.HostPlan
	next           uint64
}

func (a *Agent) planDiscoveryWindow(scope []string) discoveryWindow {
	plan, rejected := discovery.NewHostPlan(scope, a.cfg.Discovery.Scanless)
	work := a.workGate.Snapshot(time.Now())
	if work.Required {
		plan.Key += fmt.Sprintf(":work:%d", work.Generation)
	}
	for _, err := range rejected {
		a.log.Warn("skip discovery scope", slog.String("error", err.Error()))
	}
	if !a.discoveryCheckpointLoaded {
		a.discoveryCheckpointLoaded = true
		if a.cfg.DataDir != "" {
			raw, err := atomicfile.ReadBounded(filepath.Join(a.cfg.DataDir, discoveryProgressFile), 1024)
			if err == nil {
				err = json.Unmarshal(raw, &a.discoveryCheckpoint)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				a.discoveryCheckpoint = discoveryCheckpoint{}
				a.log.Warn("discovery checkpoint rejected; restarting scope", slog.String("error", err.Error()))
			}
		}
	}
	offset := uint64(0)
	if a.discoveryCheckpoint.Scope == plan.Key {
		offset = a.discoveryCheckpoint.Next
	}
	hosts, next := plan.Window(offset, a.cfg.Discovery.MaxHosts)
	return discoveryWindow{hosts: hosts, plan: plan, next: next, workGeneration: work.Generation, workContinuity: work.Continuity, scopeRevision: a.workScopeRevision()}
}

func (a *Agent) discoveryWindowStillOwned(window discoveryWindow) bool {
	work := a.workGate.Snapshot(time.Now())
	return work.Live && work.Generation == window.workGeneration && work.Continuity == window.workContinuity && window.scopeRevision == a.workScopeRevision()
}

func (a *Agent) completeDiscoveryWindow(window discoveryWindow) {
	a.discoveryCheckpoint = discoveryCheckpoint{Scope: window.plan.Key, Next: window.next}
	if a.cfg.DataDir != "" {
		raw, err := json.Marshal(a.discoveryCheckpoint)
		if err == nil {
			err = atomicfile.WritePrivate(filepath.Join(a.cfg.DataDir, discoveryProgressFile), raw)
		}
		if err != nil {
			a.log.Error("discovery checkpoint could not be persisted", slog.String("error", err.Error()))
		}
	}
	a.log.Info("discovery scope progress", slog.Uint64("totalHosts", window.plan.Total),
		slog.Int("windowHosts", len(window.hosts)), slog.Uint64("nextOffset", window.next), slog.Bool("passComplete", window.next == 0))
}
