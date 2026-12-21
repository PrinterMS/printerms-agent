//go:build traydev

package tray

import (
	"time"

	"github.com/PrinterMS/printerms-agent/internal/publicstatus"
)

var previewStates = map[string]func(now time.Time) Snapshot{
	"notinstalled": func(now time.Time) Snapshot { return Snapshot{Service: ServiceNotInstalled, Now: now} },
	"stopped":      func(now time.Time) Snapshot { return previewNode(now, nil, ServiceStopped) },
	"starting":     func(now time.Time) Snapshot { return previewNode(now, nil, ServiceStarting) },
	"nostatus":     func(now time.Time) Snapshot { return Snapshot{Service: ServiceRunning, Now: now} },
	"active":       func(now time.Time) Snapshot { return previewNode(now, nil, ServiceRunning) },
	"standby": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) { status.Role = publicstatus.RoleStandby }, ServiceRunning)
	},
	"connecting": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) {
			status.LastHeartbeatAt = nil
			attempt := now.Add(-time.Minute)
			status.LastAttemptAt = &attempt
		}, ServiceRunning)
	},
	"disconnected": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) {
			last := now.Add(-3 * time.Hour)
			status.LastHeartbeatAt = &last
			attempt := now.Add(-2 * time.Minute)
			status.LastAttemptAt = &attempt
			status.LastAttemptFailed = true
		}, ServiceRunning)
	},
	"unauthorized": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) { status.Unauthorized = true }, ServiceRunning)
	},
	"restricted": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) { status.UpdateMode = "approval" }, ServiceRunning)
	},
	"update-approval": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) {
			status.UpdateMode, status.UpdateApproval = "approval", true
			status.Update = &publicstatus.Update{State: "blocked_by_policy", Detail: "approval_required", TargetVersion: "1.12.0"}
		}, ServiceRunning)
	},
	"update-managed": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) {
			status.UpdateMode = "managed"
			status.Update = &publicstatus.Update{State: "blocked_by_policy", TargetVersion: "1.12.0"}
		}, ServiceRunning)
	},
	"update-soak": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) {
			status.Update = &publicstatus.Update{State: "soak_waiting", TargetVersion: "1.12.0"}
		}, ServiceRunning)
	},
	"update-installing": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) {
			status.Update = &publicstatus.Update{State: "installing", TargetVersion: "1.12.0"}
		}, ServiceRunning)
	},
	"update-failed": func(now time.Time) Snapshot {
		return previewNode(now, func(status *publicstatus.Status) {
			status.Update = &publicstatus.Update{State: "failed", TargetVersion: "1.12.0"}
		}, ServiceRunning)
	},
}

func previewNode(now time.Time, edit func(*publicstatus.Status), service ServiceState) Snapshot {
	heartbeat := now.Add(-2 * time.Minute)
	status := publicstatus.Status{
		SchemaVersion: 1, UpdatedAt: heartbeat, AgentVersion: "1.11.0", Role: publicstatus.RoleActive,
		HeartbeatIntervalSeconds: 300, LastHeartbeatAt: &heartbeat, LastAttemptAt: &heartbeat,
		Printers: 12, Discovery: "complete", UpdateMode: "automatic",
	}
	if edit != nil {
		edit(&status)
	}
	return Snapshot{Service: service, Status: &status, Now: now}
}

func PreviewSnapshot(state string, now time.Time) (Snapshot, bool) {
	build, ok := previewStates[state]
	if !ok {
		return Snapshot{}, false
	}
	return build(now), true
}
