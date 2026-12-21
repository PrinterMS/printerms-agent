package agent

import (
	"context"
	"math/rand"
	"time"
)

const (
	minBackoff = 30 * time.Second
	maxBackoff = 15 * time.Minute
)

// ADR-0086
func nextBackoff(cur time.Duration) time.Duration {
	if cur <= 0 {
		return minBackoff
	}
	if n := cur * 2; n < maxBackoff {
		return n
	}
	return maxBackoff
}

// ADR-0086
func jitterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	span := int64(d) / 5
	return d + time.Duration(rand.Int63n(2*span+1)-span)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		d = time.Millisecond
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func minutes(m int) time.Duration { return time.Duration(m) * time.Minute }
