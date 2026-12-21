package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
)

const drainPageBytes = 16 << 20

// ADR-0068
func (a *Agent) enqueue(batch proto.TelemetryBatch) bool {
	a.roleGateMu.RLock()
	defer a.roleGateMu.RUnlock()
	if a.currentRole() == roleStandby && !a.workGate.Snapshot(time.Now()).Required {
		return false
	}
	if a.unauthorized.Load() && (batch.Kind == proto.KindStatus || batch.Kind == proto.KindCapabilities) {
		return false
	}
	items, err := a.outboundItems(batch)
	if err != nil {
		a.log.Warn("telemetry batch is not queueable", slog.String("kind", batch.Kind), slog.String("error", err.Error()))
		return false
	}
	limits, usesFaultReserve := outboxLimits(batch)
	if err := a.queue.EnqueueMany(items, limits); err != nil {
		if errors.Is(err, queue.ErrCapacity) {
			a.outboxCapacityBlocked.Store(true)
			a.log.Error("outbox capacity reached; preserving pending telemetry and retrying later",
				slog.String("kind", batch.Kind), slog.Int("maxBatches", limits.MaxBatches),
				slog.Int64("maxBytes", limits.MaxBytes), slog.Bool("faultReserve", usesFaultReserve))
		} else {
			a.log.Error("enqueue batch", slog.String("error", err.Error()))
		}
		return false
	}
	if !usesFaultReserve {
		a.outboxCapacityBlocked.Store(false)
	}
	a.wakeUpload()
	return true
}

func (a *Agent) outboundItems(batch proto.TelemetryBatch) ([]queue.Item, error) {
	sent := outboundBatch(batch, a.cfg.ReportPrinterAddress())
	if a.outboundObserver != nil {
		a.outboundObserver(batch, sent)
	}
	return a.prepareQueueItems(sent)
}

func (a *Agent) wakeUpload() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func outboxLimits(batch proto.TelemetryBatch) (queue.Limits, bool) {
	if statusBatchHasFaultEvidence(batch) {
		return queue.Limits{MaxBatches: maxOutboxBatches, MaxBytes: maxOutboxBytes}, true
	}
	return queue.Limits{MaxBatches: generalOutboxMaxBatches, MaxBytes: generalOutboxMaxBytes}, false
}

func statusBatchHasFaultEvidence(batch proto.TelemetryBatch) bool {
	if batch.Kind != proto.KindStatus {
		return false
	}
	for i := range batch.Statuses {
		status := &batch.Statuses[i]
		if status.DeviceStatus == "stopped" || status.ErrorBits != "" || status.Detail != "" || len(status.Alerts) > 0 {
			return true
		}
	}
	return false
}

// ADR-0068
func (a *Agent) prepareQueueItems(batch proto.TelemetryBatch) ([]queue.Item, error) {
	batch.AgentVersion = a.version
	if batch.Platform == "" {
		batch.Platform = runtime.GOOS
	}
	if batch.Architecture == "" {
		batch.Architecture = runtime.GOARCH
	}
	if err := batch.Validate(); err != nil {
		filtered, dropped := batch.WithoutInvalidRecords()
		if len(dropped) == 0 || filtered.DeviceCount() == 0 {
			return nil, fmt.Errorf("validate telemetry batch: %w", err)
		}
		if err := filtered.Validate(); err != nil {
			return nil, fmt.Errorf("validate telemetry batch: %w", err)
		}
		a.log.Warn("dropped device records that failed validation", slog.String("kind", batch.Kind),
			slog.Int("dropped", len(dropped)), slog.Int("kept", filtered.DeviceCount()), slog.String("firstError", dropped[0].Error()))
		batch = filtered
	}
	payload, err := json.Marshal(batch)
	if err != nil {
		return nil, fmt.Errorf("marshal telemetry batch: %w", err)
	}
	if len(payload) <= maxQueuedPayloadBytes {
		return []queue.Item{{BatchID: batch.BatchID, Payload: payload}}, nil
	}
	left, right, ok := splitTelemetryBatch(batch)
	if !ok {
		return nil, fmt.Errorf("single %s telemetry record exceeds %d-byte payload limit", batch.Kind, maxQueuedPayloadBytes)
	}
	leftItems, err := a.prepareQueueItems(left)
	if err != nil {
		return nil, err
	}
	rightItems, err := a.prepareQueueItems(right)
	if err != nil {
		return nil, err
	}
	return append(leftItems, rightItems...), nil
}

// ADR-0068
func splitTelemetryBatch(batch proto.TelemetryBatch) (proto.TelemetryBatch, proto.TelemetryBatch, bool) {
	left, right := batch, batch
	right.BatchID = randomID()
	ok := true
	switch batch.Kind {
	case proto.KindCounters:
		left.Counters, right.Counters, ok = halves(batch.Counters)
	case proto.KindSupplies:
		if len(batch.Supplies) < 2 {
			return proto.TelemetryBatch{}, proto.TelemetryBatch{}, false
		}
		mid := len(batch.Supplies) / 2
		for mid < len(batch.Supplies) && batch.Supplies[mid-1].Device.Serial == batch.Supplies[mid].Device.Serial {
			mid++
		}
		if mid == len(batch.Supplies) {
			mid = len(batch.Supplies) / 2
			for mid > 0 && batch.Supplies[mid-1].Device.Serial == batch.Supplies[mid].Device.Serial {
				mid--
			}
		}
		if mid == 0 || mid == len(batch.Supplies) {
			return proto.TelemetryBatch{}, proto.TelemetryBatch{}, false
		}
		left.Supplies, right.Supplies = batch.Supplies[:mid], batch.Supplies[mid:]
	case proto.KindStatus:
		left.Statuses, right.Statuses, ok = halves(batch.Statuses)
	case proto.KindAlerts:
		left.Alerts, right.Alerts, ok = halves(batch.Alerts)
	case proto.KindEvidence:
		left.Evidence, right.Evidence, ok = halves(batch.Evidence)
	case proto.KindCapabilities:
		left.Capabilities, right.Capabilities, ok = halves(batch.Capabilities)
	default:
		ok = false
	}
	if !ok {
		return proto.TelemetryBatch{}, proto.TelemetryBatch{}, false
	}
	return left, right, true
}

func halves[T any](s []T) (left, right []T, ok bool) {
	if len(s) < 2 {
		return nil, nil, false
	}
	mid := len(s) / 2
	return s[:mid], s[mid:], true
}

// ADR-0068
func (a *Agent) uploadLoop(ctx context.Context) {
	backoff := time.Duration(0)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-a.wake:
			if backoff > 0 {
				continue
			}
		}
		retryAfter, failed, more := a.drain(ctx)
		if !failed {
			backoff = 0
			resetTimer(timer, nextUploadWait(more))
			continue
		}
		backoff = nextBackoff(backoff)
		wait := backoff
		if retryAfter > wait {
			wait = retryAfter
		}
		wait = jitterDuration(wait)
		a.log.Warn("upload backing off", slog.Duration("retryIn", wait))
		resetTimer(timer, wait)
	}
}

func nextUploadWait(more bool) time.Duration {
	if more {
		return 0
	}
	return uploadSafetyInterval
}

func resetTimer(timer *time.Timer, wait time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(wait)
}

// ADR-0068 ADR-0649
func (a *Agent) drain(ctx context.Context) (time.Duration, bool, bool) {
	items, err := a.queue.PendingBytes(drainPageSize, drainPageBytes)
	if err != nil {
		a.log.Error("read outbox", slog.String("error", err.Error()))
		return 0, true, false
	}
	var accepted []string
	flush := func() bool {
		if len(accepted) == 0 {
			return true
		}
		if err := a.acknowledgeQueueItems(accepted); err != nil {
			a.log.Error("server accepted telemetry but local ACK failed; retaining for idempotent replay",
				slog.Int("batches", len(accepted)), slog.String("batchId", accepted[0]), slog.String("error", err.Error()))
			return false
		}
		accepted = nil
		a.unauthorized.Store(false)
		return true
	}
	for _, item := range items {
		if ctx.Err() != nil {
			return 0, !flush(), false
		}
		if !json.Valid(item.Payload) {
			if !a.deadLetter(item.BatchID, "queued payload is not valid JSON", errors.New("invalid JSON")) {
				flush()
				return 0, true, false
			}
			continue
		}
		err := a.sendQueuedPayload(ctx, item.Payload)
		switch {
		case err == nil:
			accepted = append(accepted, item.BatchID)
		case errors.Is(err, client.ErrRejected):
			if !a.deadLetter(item.BatchID, "server permanently rejected telemetry", err) {
				flush()
				return 0, true, false
			}
		case errors.Is(err, client.ErrUnauthorized):
			flush()
			firstRejection := !a.unauthorized.Swap(true)
			if firstRejection {
				if remote, controlErr := a.client.FetchConfig(ctx); controlErr == nil {
					a.handleRemoteConfig(ctx, remote)
				} else if !errors.Is(controlErr, client.ErrUnauthorized) {
					a.log.Warn("control probe after telemetry rejection failed", slog.String("error", controlErr.Error()))
				}
			}
			a.log.Error("device token rejected; rotate the token in PrinterMS and update the agent. Holding telemetry.")
			return 0, true, false
		default:
			flush()
			a.log.Warn("upload failed; will retry", slog.String("error", err.Error()))
			return client.RetryAfter(err), true, false
		}
	}
	if !flush() {
		return 0, true, false
	}
	if len(items) > 0 && a.pageWasCut(items) {
		return 0, false, true
	}
	return a.drainEvidence(ctx)
}

func (a *Agent) pageWasCut(items []queue.Item) bool {
	if len(items) >= drainPageSize {
		return true
	}
	total := 0
	for _, item := range items {
		total += len(item.Payload)
	}
	return int64(total+maxQueuedPayloadBytes) > drainPageBytes
}

// ADR-0068
func (a *Agent) sendQueuedPayload(ctx context.Context, payload []byte) error {
	if bytes.Contains(payload, []byte(`"architecture":`)) {
		return a.client.SendTelemetryRaw(ctx, payload)
	}
	var batch proto.TelemetryBatch
	if err := json.Unmarshal(payload, &batch); err != nil {
		return a.client.SendTelemetryRaw(ctx, payload)
	}
	return a.client.SendTelemetry(ctx, batch)
}

func (a *Agent) acknowledgeQueueItems(batchIDs []string) error {
	if a.ackQueueItem != nil {
		return a.ackQueueItem(batchIDs)
	}
	return a.queue.AckMany(batchIDs)
}

func (a *Agent) deadLetter(batchID, reason string, cause error) bool {
	if err := a.queue.DeadLetter(batchID); err != nil {
		a.log.Error("cannot preserve rejected telemetry in dead-letter store",
			slog.String("batchId", batchID), slog.String("reason", reason), slog.String("error", err.Error()))
		return false
	}
	a.log.Error("telemetry moved to dead-letter store; operator action required",
		slog.String("batchId", batchID), slog.String("reason", reason), slog.String("error", cause.Error()))
	return true
}
