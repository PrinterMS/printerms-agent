package worklease

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"sync"
	"time"
)

const (
	Protocol    = 1
	BucketCount = 256
	MaxLease    = 3 * time.Minute
	clockMargin = time.Second
)

var (
	ErrNoLease = errors.New("network work is not assigned or its lease expired")
	ErrStale   = errors.New("stale work assignment")
	ErrInvalid = errors.New("invalid work assignment")
)

type Assignment struct {
	Protocol          int   `json:"protocol"`
	Generation        int64 `json:"generation"`
	Buckets           []int `json:"buckets"`
	LeaseMilliseconds int64 `json:"lease_ms"`
}

// ADR-0094
type Gate struct {
	mu               sync.Mutex
	required         bool
	generation       int64
	continuity       uint64
	lastRequest      time.Time
	deadline         time.Time
	buckets          [BucketCount]bool
	epoch            context.Context
	cancel           context.CancelFunc
	unleasedInFlight int
}

// ADR-0094
type Snapshot struct {
	Continuity uint64
	Required   bool
	Generation int64
	Live       bool
}

func (g *Gate) Snapshot(now time.Time) Snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	return Snapshot{Continuity: g.continuity, Required: g.required, Generation: g.generation, Live: !g.required || (g.epoch != nil && beforeDeadline(now, g.deadline))}
}

func (g *Gate) Allows(host string, localUSB bool, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.allows(host, localUSB, now)
}

func (g *Gate) allows(host string, localUSB bool, now time.Time) bool {
	if !g.required {
		return true
	}
	if !beforeDeadline(now, g.deadline) || g.epoch == nil {
		return false
	}
	if localUSB {
		return true
	}
	bucket, err := AddressBucket(host)
	return err == nil && g.buckets[bucket]
}

func (g *Gate) Require() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.requireLocked()
}

func (g *Gate) requireLocked() {
	if !g.required {
		g.invalidate()
	}
	g.required = true
}

// ADR-0094
func (g *Gate) UnleasedDrained() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.required && g.unleasedInFlight == 0
}

// ADR-0094
func (g *Gate) CancelOperations() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.continuity++
	if g.cancel != nil {
		g.cancel()
	}
	g.epoch, g.cancel = context.WithCancel(context.Background())
}

// ADR-0094
func (g *Gate) Apply(a Assignment, requestedAt, now time.Time) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.requireLocked()
	if requestedAt.Before(g.lastRequest) || a.Generation < g.generation {
		return false, ErrStale
	}
	buckets, err := validate(a, requestedAt, now)
	if err != nil {
		g.invalidate()
		return false, err
	}
	if g.generation == a.Generation && g.generation > 0 && buckets != g.buckets {
		g.invalidate()
		return false, ErrInvalid
	}
	deadline := requestedAt.Add(time.Duration(a.LeaseMilliseconds)*time.Millisecond - clockMargin)
	if !beforeDeadline(now, deadline) {
		return false, ErrNoLease
	}
	changed := g.generation != a.Generation || g.epoch == nil || !beforeDeadline(now, g.deadline)
	if changed {
		g.invalidate()
		g.epoch, g.cancel = context.WithCancel(context.Background())
	}
	g.generation, g.lastRequest = a.Generation, requestedAt
	g.deadline, g.buckets = deadline, buckets
	return changed, nil
}

func validate(a Assignment, requestedAt, now time.Time) ([BucketCount]bool, error) {
	var buckets [BucketCount]bool
	if a.Protocol != Protocol || a.Generation <= 0 || a.LeaseMilliseconds < 0 ||
		a.LeaseMilliseconds > MaxLease.Milliseconds() || requestedAt.IsZero() || requestedAt.After(now) || len(a.Buckets) > BucketCount {
		return buckets, ErrInvalid
	}
	for _, b := range a.Buckets {
		if b < 0 || b >= BucketCount || buckets[b] {
			return buckets, ErrInvalid
		}
		buckets[b] = true
	}
	return buckets, nil
}

func (g *Gate) invalidate() {
	g.continuity++
	if g.cancel != nil {
		g.cancel()
	}
	g.cancel, g.epoch = nil, nil
	g.deadline = time.Time{}
}

// ADR-0094
func (g *Gate) Begin(parent context.Context, host string, localUSB bool, now time.Time) (context.Context, context.CancelFunc, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := parent.Err(); err != nil {
		return nil, nil, err
	}
	if !g.required {
		if g.epoch == nil {
			g.epoch, g.cancel = context.WithCancel(context.Background())
		}
		ctx, cancel := context.WithCancel(parent)
		stop := context.AfterFunc(g.epoch, cancel)
		g.unleasedInFlight++
		var once sync.Once
		return ctx, func() {
			once.Do(func() {
				stop()
				cancel()
				g.mu.Lock()
				g.unleasedInFlight--
				g.mu.Unlock()
			})
		}, nil
	}
	if !g.allows(host, localUSB, now) {
		return nil, nil, ErrNoLease
	}
	remaining := min(g.deadline.Sub(now), g.deadline.Round(0).Sub(now.Round(0)))
	ctx, cancel := context.WithDeadline(parent, now.Add(remaining))
	stop := context.AfterFunc(g.epoch, cancel)
	return ctx, func() { stop(); cancel() }, nil
}

func beforeDeadline(now, deadline time.Time) bool {
	return now.Before(deadline) && now.Round(0).Before(deadline.Round(0))
}

// ADR-0094
func AddressBucket(host string) (int, error) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return 0, ErrInvalid
	}
	ip = ip.Unmap().WithZone("")
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
		return 0, ErrInvalid
	}
	digest := sha256.Sum256([]byte(ip.String()))
	return int(digest[0]), nil
}
