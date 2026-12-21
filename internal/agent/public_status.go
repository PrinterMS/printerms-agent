package agent

import (
	"errors"
	"log/slog"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/publicstatus"
)

type publicStatusState struct {
	seeded       bool
	lastSuccess  time.Time
	lastAttempt  time.Time
	lastFailed   bool
	unauthorized bool
	written      *publicstatus.Status
	writeError   string
}

func (a *Agent) recordHeartbeatAttempt(err error) {
	now := time.Now().UTC()
	a.publicStatusMu.Lock()
	defer a.publicStatusMu.Unlock()
	a.publicStatus.lastAttempt = now
	a.publicStatus.lastFailed = err != nil
	a.publicStatus.unauthorized = errors.Is(err, client.ErrUnauthorized)
	if err == nil {
		a.publicStatus.lastSuccess = now
	}
}

func (a *Agent) publishStatus() {
	if a.cfg == nil || a.cfg.StatusFile == "" {
		return
	}
	a.publicStatusMu.Lock()
	defer a.publicStatusMu.Unlock()
	if !a.publicStatus.seeded {
		a.publicStatus.seeded = true
		if a.publicStatus.lastSuccess.IsZero() {
			a.publicStatus.lastSuccess = a.persistedHeartbeatTime()
		}
	}
	snapshot := a.publicStatusSnapshot(time.Now().UTC())
	comparable := snapshot
	comparable.UpdatedAt = time.Time{}
	if a.publicStatus.written != nil && reflect.DeepEqual(comparable, *a.publicStatus.written) {
		return
	}
	raw, err := publicstatus.Encode(snapshot)
	if err == nil {
		err = publicstatus.Write(a.cfg.StatusFile, raw)
	}
	if err != nil {
		if message := err.Error(); message != a.publicStatus.writeError {
			a.publicStatus.writeError = message
			a.log.Warn("local status file not updated", slog.String("error", message))
		}
		return
	}
	a.publicStatus.written = &comparable
	a.publicStatus.writeError = ""
}

func (a *Agent) publicStatusSnapshot(now time.Time) publicstatus.Status {
	a.mu.Lock()
	printers := len(a.devices)
	a.mu.Unlock()
	state := a.publicStatus
	status := publicstatus.Status{
		SchemaVersion:            publicstatus.SchemaVersion,
		UpdatedAt:                now,
		AgentVersion:             publicVersion(a.version),
		Role:                     a.currentRole(),
		HeartbeatIntervalSeconds: int(a.effectiveInterval(tierHeartbeat) / time.Second),
		LastHeartbeatAt:          timePointer(state.lastSuccess),
		LastAttemptAt:            timePointer(state.lastAttempt),
		LastAttemptFailed:        state.lastFailed,
		Unauthorized:             state.unauthorized || a.unauthorized.Load(),
		Printers:                 printers,
		Discovery:                publicToken(a.discoveryHealthState()),
		UpdateMode:               publicToken(a.cfg.UpdateMode()),
		UpdateApproval:           a.cfg.RequiresApproval(),
	}
	if a.updateStatus != nil {
		if current := a.updateStatus.Current(); current != nil && publicstatus.ValidToken(current.State) {
			update := &publicstatus.Update{State: current.State, Detail: publicToken(current.FailureDetail)}
			if update.Detail == "" {
				update.Detail = publicToken(current.FailureCode)
			}
			if publicstatus.ValidVersion(current.TargetVersion) {
				update.TargetVersion = current.TargetVersion
			}
			status.Update = update
		}
	}
	return status
}

func (a *Agent) persistedHeartbeatTime() time.Time {
	raw, err := atomicfile.ReadBounded(filepath.Join(a.cfg.DataDir, heartbeatProofFile), 128)
	if err != nil {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(raw)))
	if err != nil || at.After(time.Now().Add(time.Minute)) {
		return time.Time{}
	}
	return at.UTC()
}

func publicVersion(version string) string {
	if publicstatus.ValidVersion(version) {
		return version
	}
	return "0.0.0-dev"
}

func publicToken(value string) string {
	if publicstatus.ValidToken(value) {
		return value
	}
	return ""
}

func timePointer(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	return &at
}
