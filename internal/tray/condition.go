// ADR-0121
package tray

import (
	"time"

	"github.com/PrinterMS/printerms-agent/internal/publicstatus"
)

type ServiceState int

const (
	ServiceUnknown ServiceState = iota
	ServiceNotInstalled
	ServiceStopped
	ServiceStarting
	ServiceRunning
	ServiceStopping
)

type Condition int

const (
	ConditionUnknown Condition = iota
	ConditionNotInstalled
	ConditionStopped
	ConditionStarting
	ConditionNoStatus
	ConditionUnauthorized
	ConditionConnecting
	ConditionDisconnected
	ConditionStandby
	ConditionActive
)

type Level int

const (
	LevelNeutral Level = iota
	LevelOK
	LevelStandby
	LevelWarning
	LevelError
)

const (
	// ADR-0120
	minimumStaleAfter = 10 * time.Minute
	// ADR-0120
	startupGrace = 3 * time.Minute
)

type Snapshot struct {
	Service ServiceState
	Status  *publicstatus.Status
	Now     time.Time
}

// ADR-0120
func Evaluate(snapshot Snapshot) Condition {
	switch snapshot.Service {
	case ServiceNotInstalled:
		return ConditionNotInstalled
	case ServiceStopped, ServiceStopping:
		return ConditionStopped
	case ServiceStarting:
		return ConditionStarting
	case ServiceRunning:
	default:
		return ConditionUnknown
	}
	status := snapshot.Status
	if status == nil {
		return ConditionNoStatus
	}
	if status.Unauthorized {
		return ConditionUnauthorized
	}
	if status.LastHeartbeatAt == nil || snapshot.Now.Sub(*status.LastHeartbeatAt) > StaleAfter(*status) {
		if status.LastAttemptAt == nil || !status.LastAttemptFailed && snapshot.Now.Sub(*status.LastAttemptAt) <= startupGrace {
			return ConditionConnecting
		}
		return ConditionDisconnected
	}
	if status.Role == publicstatus.RoleStandby {
		return ConditionStandby
	}
	return ConditionActive
}

// ADR-0120
func StaleAfter(status publicstatus.Status) time.Duration {
	interval := time.Duration(status.HeartbeatIntervalSeconds) * time.Second
	if stale := 2*interval + 2*time.Minute; stale > minimumStaleAfter {
		return stale
	}
	return minimumStaleAfter
}

func LevelOf(condition Condition) Level {
	switch condition {
	case ConditionActive:
		return LevelOK
	case ConditionStandby:
		return LevelStandby
	case ConditionStarting, ConditionConnecting, ConditionDisconnected:
		return LevelWarning
	case ConditionStopped, ConditionUnauthorized:
		return LevelError
	default:
		return LevelNeutral
	}
}

func (condition Condition) Running() bool {
	switch condition {
	case ConditionNoStatus, ConditionUnauthorized, ConditionConnecting, ConditionDisconnected, ConditionStandby, ConditionActive:
		return true
	default:
		return false
	}
}

func (condition Condition) healthy() bool {
	return condition == ConditionActive || condition == ConditionStandby
}
