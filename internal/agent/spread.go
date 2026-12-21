package agent

import (
	"context"
	"hash/fnv"
	"sort"
	"time"
)

// ADR-0064
const spreadSlots = 12

// ADR-0064
func spreadOffset(key string, interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return time.Duration(h.Sum32()%spreadSlots) * (interval / spreadSlots)
}

// ADR-0064
func (a *Agent) pollSpread(ctx context.Context, devs []*device, interval time.Duration, poll func(context.Context, []*device)) {
	if interval >= 24*time.Hour || len(devs) <= 1 {
		poll(ctx, devs)
		return
	}
	groups := map[time.Duration][]*device{}
	for _, d := range devs {
		d.stateMu.Lock()
		key := deviceKey(d.manufacturer, d.serial)
		d.stateMu.Unlock()
		offset := spreadOffset(key, interval)
		groups[offset] = append(groups[offset], d)
	}
	offsets := make([]time.Duration, 0, len(groups))
	for offset := range groups {
		offsets = append(offsets, offset)
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	start := time.Now()
	for _, offset := range offsets {
		if !a.spreadWait(ctx, time.Until(start.Add(offset))) {
			return
		}
		poll(ctx, groups[offset])
	}
}

func (a *Agent) spreadWait(ctx context.Context, delay time.Duration) bool {
	if a.spreadWaitFn != nil {
		return a.spreadWaitFn(ctx, delay)
	}
	if delay <= 0 {
		return ctx.Err() == nil
	}
	return sleepCtx(ctx, delay)
}
