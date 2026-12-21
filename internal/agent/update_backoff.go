package agent

import (
	"strconv"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
)

const (
	// ADR-0087
	updateRetryInitialDelay = time.Minute
	// ADR-0087
	updateRetryMaxDelay = 6 * time.Hour
)

// ADR-0087
type updateBackoff struct {
	key   string
	delay time.Duration
	until time.Time
}

// ADR-0087
func updateAssignmentKey(assignment *client.RemoteUpdate) string {
	return assignment.TargetVersion + "|" + strconv.FormatUint(assignment.ManifestSequence, 10) + "|" + assignment.ManifestDigest +
		"|" + assignment.RetryToken
}

func (backoff *updateBackoff) waiting(key string, now time.Time) bool {
	return backoff.key == key && now.Before(backoff.until)
}

func (backoff *updateBackoff) failed(key string, now time.Time) time.Duration {
	switch {
	case backoff.key != key || backoff.delay <= 0:
		backoff.key, backoff.delay = key, updateRetryInitialDelay
	default:
		backoff.delay = min(2*backoff.delay, updateRetryMaxDelay)
	}
	backoff.until = now.Add(backoff.delay)
	return backoff.delay
}

func (a *Agent) updateClock() time.Time {
	if a.updateNow != nil {
		return a.updateNow()
	}
	return time.Now()
}
