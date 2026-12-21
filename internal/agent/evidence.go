package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/evidence"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
)

const (
	evidenceOutboxMaxBatches       = 400
	evidenceOutboxMaxBytes   int64 = 64 << 20
	evidenceDrainPage              = 8
)

type evidenceRuntime struct {
	mu        sync.Mutex
	on        bool
	plan      evidence.Plan
	refused   string
	store     *evidence.Store
	collector evidence.Collector
	ready     bool
	surveys   chan struct{}
	running   atomic.Bool
	full      atomic.Bool
	query     printeripp.EvidenceQueryFunc
	fetch     func(context.Context, string) ([]byte, string, error)
}

type evidencePending struct {
	key     string
	state   evidence.DeviceState
	reading evidence.Reading
}

func (a *Agent) initEvidence(query printeripp.EvidenceQueryFunc) {
	r := &a.evidence
	r.plan = evidence.CompiledDefault()
	r.surveys = make(chan struct{}, boundary.V1.Budgets.Survey.ConcurrentDevices)
	r.query = query
	if a.client != nil {
		r.fetch = a.client.FetchEvidencePlan
	}
	if a.cfg == nil || a.cfg.DataDir == "" {
		r.store = evidence.OpenStore("")
		return
	}
	r.store = evidence.OpenStore(a.cfg.DataDir)
	key, err := boundary.LoadOrCreateLabelKey(a.cfg.DataDir)
	if err != nil {
		if a.log != nil {
			a.log.Warn("evidence label key is unavailable; evidence stays off", slog.String("error", err.Error()))
		}
		return
	}
	r.collector = evidence.NewCollector(boundary.NewLabeler(key, a.cfg.ClearLabels()))
	r.ready = true
}

func (a *Agent) evidenceOn() bool {
	a.evidence.mu.Lock()
	defer a.evidence.mu.Unlock()
	return a.evidence.on && a.evidence.ready && len(a.cfg.CollectionChannels()) > 0
}

func (a *Agent) evidencePlan(now time.Time) evidence.Plan {
	a.evidence.mu.Lock()
	defer a.evidence.mu.Unlock()
	if a.evidence.plan.Expired(now) {
		a.evidence.plan = evidence.CompiledDefault()
	}
	return a.evidence.plan
}

// ADR-0649
func (a *Agent) applyEvidenceSwitch(ctx context.Context, remote client.RemoteConfig) {
	r := &a.evidence
	if !remote.Evidence {
		a.switchEvidenceOff("the server switched evidence off")
		return
	}
	r.mu.Lock()
	r.on = true
	current, refused := r.plan.ID, r.refused
	r.mu.Unlock()
	if remote.EvidencePlanDigest == current || (remote.EvidencePlanDigest == refused && current == "") {
		return
	}
	if remote.EvidencePlanDigest == "" || r.fetch == nil {
		a.setEvidencePlan(evidence.CompiledDefault())
		return
	}
	raw, served, err := r.fetch(ctx, current)
	switch {
	case errors.Is(err, client.ErrEvidencePlanUnchanged):
		return
	case errors.Is(err, client.ErrEvidenceOff):
		a.switchEvidenceOff("the server has no evidence plan for this agent")
		return
	case err != nil:
		a.log.Warn("evidence plan fetch failed; keeping the current plan", slog.String("error", err.Error()))
		return
	}
	plan, err := evidence.DecodePlan(raw, time.Now())
	if err == nil && (plan.ID != remote.EvidencePlanDigest || (served != "" && served != plan.ID)) {
		err = errors.New("the served plan id does not match the announced digest")
	}
	if err != nil {
		a.log.Warn("evidence plan refused; using the compiled default", slog.String("error", err.Error()))
		r.mu.Lock()
		r.plan, r.refused = evidence.CompiledDefault(), remote.EvidencePlanDigest
		r.mu.Unlock()
		return
	}
	a.setEvidencePlan(plan)
}

func (a *Agent) setEvidencePlan(plan evidence.Plan) {
	a.evidence.mu.Lock()
	a.evidence.plan, a.evidence.refused = plan, ""
	a.evidence.mu.Unlock()
}

func (a *Agent) switchEvidenceOff(reason string) {
	a.evidence.mu.Lock()
	a.evidence.on, a.evidence.plan = false, evidence.CompiledDefault()
	a.evidence.mu.Unlock()
	a.purgeEvidence(reason)
}

// ADR-0649
func (a *Agent) purgeEvidence(reason string) {
	purged := 0
	if a.queue != nil {
		if batches, _, err := a.queue.EvidenceStats(); err == nil && batches > 0 {
			purged, err = a.queue.PurgeEvidence()
			if err != nil {
				a.log.Error("queued evidence could not be purged", slog.String("error", err.Error()))
			}
		}
	}
	if a.evidence.store != nil {
		if err := a.evidence.store.Purge(); err != nil {
			a.log.Error("evidence state could not be purged", slog.String("error", err.Error()))
		}
	}
	a.evidence.full.Store(false)
	if purged > 0 {
		a.log.Info("queued evidence purged", slog.String("reason", reason), slog.Int("batches", purged))
	}
}

// ADR-0649
func (a *Agent) startEvidence(ctx context.Context, devs []*device, force bool) {
	if len(devs) == 0 || !a.evidenceOn() || !a.evidence.running.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer a.evidence.running.Store(false)
		a.collectEvidence(ctx, devs, force)
	}()
}

// ADR-0648
func (a *Agent) collectEvidence(ctx context.Context, devs []*device, force bool) {
	if !a.evidenceOn() {
		return
	}
	pending := pollEach(ctx, devs, func(registered *device) (evidencePending, bool) {
		return a.readEvidence(ctx, registered, force)
	})
	now := time.Now()
	for part := range slices.Chunk(pending, evidence.MaxReadingsPerBatch) {
		readings := make([]evidence.Reading, 0, len(part))
		for _, p := range part {
			readings = append(readings, p.reading)
		}
		batch, err := evidence.Batch(proto.TelemetryBatch{BatchID: a.newBatchID(), CapturedAt: now.UTC()}, readings)
		if err != nil {
			a.log.Warn("evidence batch is not valid", slog.String("error", err.Error()))
			continue
		}
		if !a.enqueueEvidence(batch) {
			continue
		}
		for _, p := range part {
			a.evidence.store.Put(p.key, p.state)
		}
	}
	if err := a.evidence.store.Save(now); err != nil {
		a.log.Warn("evidence state could not be saved", slog.String("error", err.Error()))
	}
}

// ADR-0648 ADR-0649 ADR-0736
func (a *Agent) readEvidence(ctx context.Context, registered *device, force bool) (evidencePending, bool) {
	if a.evidence.full.Load() {
		return evidencePending{}, false
	}
	copied := registered.pollCopy()
	now := time.Now().UTC()
	target := evidence.Target{Serial: copied.serial, SysObjectID: copied.sysObjectID, Model: copied.model, Firmware: copied.firmware}
	if target.Serial == "" {
		return evidencePending{}, false
	}
	key := deviceKey(copied.manufacturer, copied.serial)
	effective := a.evidencePlan(now).For(target, a.cfg.CollectionChannels(), a.cfg.SurveyAllowed())
	state := a.evidence.store.Get(key)
	decision := state.Next(target, effective, force, now)
	if !decision.Due || len(effective.Channels) == 0 {
		return evidencePending{}, false
	}
	if decision.Mode == evidence.ModeSurvey {
		select {
		case a.evidence.surveys <- struct{}{}:
			defer func() { <-a.evidence.surveys }()
		case <-ctx.Done():
			return evidencePending{}, false
		}
	}
	poll, ok := a.openDevicePoll(ctx, registered)
	if !ok {
		return evidencePending{}, false
	}
	defer poll.release()
	pass := evidence.Pass{
		Device: evidence.Device{Serial: poll.dev.serial, Manufacturer: poll.dev.manufacturer, Model: poll.dev.model,
			Firmware: poll.dev.firmware, IP: poll.dev.host},
		Mode: decision.Mode, Cursor: decision.Cursor, Effective: effective, LocalRPS: a.cfg.MaxSNMPRequestsPerSecond(),
		Fragile: state.Fragile, Manifest: evidence.ManifestDigest, CapturedAt: now,
	}
	if guard, ok := poll.sess.(*boundary.Guard); ok && poll.snmpIdentityProven {
		pass.SNMP = guard.Evidence(state.PrinterMIB && decision.Cursor != "")
	}
	if a.evidence.query != nil && (decision.Mode == evidence.ModeSurvey || state.IPP || poll.dev.identitySource == discovery.IdentitySourceIPP) {
		ippTarget, serial := poll.dev.effectiveIPPTarget(), poll.dev.serial
		pass.IPP = func(ctx context.Context, names []string) ([]printeripp.EvidenceAttribute, error) {
			return a.evidence.query(ctx, ippTarget, serial, names)
		}
	}
	if pass.SNMP == nil && pass.IPP == nil {
		return evidencePending{}, false
	}
	outcome, err := a.evidence.collector.Collect(poll.ctx, pass)
	if err != nil {
		return evidencePending{}, false
	}
	return evidencePending{key: key, state: nextEvidenceState(state, target, decision, outcome, now), reading: outcome.Reading}, true
}

// ADR-0649 ADR-0736
func nextEvidenceState(state evidence.DeviceState, target evidence.Target, decision evidence.Decision, outcome evidence.Outcome, now time.Time) evidence.DeviceState {
	state.SysObjectID, state.Firmware, state.SeenAt = target.SysObjectID, target.Firmware, now
	switch decision.Mode {
	case evidence.ModeSurvey:
		state.SurveyRunAt, state.Cursor = now, outcome.Cursor
		state.IPP, state.PrinterMIB = outcome.IPPAnswered, outcome.PrinterMIB
		if outcome.Finished {
			state.SurveyDoneAt, state.ReadAt = now, now
		}
	case evidence.ModeForced:
		state.ForcedAt, state.ReadAt = now, now
	default:
		state.ReadAt = now
	}
	if outcome.Silent {
		state.Cursor, state.Fragile, state.FragileUntil = "", true, now.Add(evidence.FragileWait)
	}
	return state
}

// ADR-0649
func (a *Agent) enqueueEvidence(batch proto.TelemetryBatch) bool {
	a.roleGateMu.RLock()
	defer a.roleGateMu.RUnlock()
	if a.currentRole() == roleStandby && !a.workGate.Snapshot(time.Now()).Required {
		return false
	}
	if !a.evidenceOn() {
		return false
	}
	items, err := a.outboundItems(batch)
	if err != nil {
		a.log.Warn("evidence batch is not queueable", slog.String("error", err.Error()))
		return false
	}
	if err := a.queue.EnqueueEvidence(items,
		queue.Limits{MaxBatches: evidenceOutboxMaxBatches, MaxBytes: evidenceOutboxMaxBytes},
		queue.Limits{MaxBatches: generalOutboxMaxBatches, MaxBytes: generalOutboxMaxBytes}); err != nil {
		if errors.Is(err, queue.ErrCapacity) {
			a.evidence.full.Store(true)
			a.log.Warn("evidence outbox is full; evidence collection pauses until it drains")
		} else {
			a.log.Error("enqueue evidence", slog.String("error", err.Error()))
		}
		return false
	}
	a.wakeUpload()
	return true
}

// ADR-0649
func (a *Agent) drainEvidence(ctx context.Context) (time.Duration, bool, bool) {
	items, err := a.queue.PendingEvidence(evidenceDrainPage, drainPageBytes)
	if err != nil {
		a.log.Error("read evidence outbox", slog.String("error", err.Error()))
		return 0, true, false
	}
	var done []string
	ack := func() bool {
		if len(done) == 0 {
			return true
		}
		if err := a.queue.AckEvidence(done); err != nil {
			a.log.Error("evidence ACK failed; retaining for idempotent replay", slog.String("error", err.Error()))
			return false
		}
		done = nil
		return true
	}
	for _, item := range items {
		if ctx.Err() != nil || !a.evidenceOn() {
			return 0, !ack(), false
		}
		if !json.Valid(item.Payload) {
			done = append(done, item.BatchID)
			continue
		}
		err := a.sendQueuedPayload(ctx, item.Payload)
		switch {
		case err == nil:
			done = append(done, item.BatchID)
		case errors.Is(err, client.ErrRejected):
			a.log.Warn("server permanently rejected an evidence batch; dropped", slog.String("batchId", item.BatchID), slog.String("error", err.Error()))
			done = append(done, item.BatchID)
		default:
			ack()
			return client.RetryAfter(err), true, false
		}
	}
	if !ack() {
		return 0, true, false
	}
	if batches, _, err := a.queue.EvidenceStats(); err == nil && batches < evidenceOutboxMaxBatches {
		a.evidence.full.Store(false)
	}
	return 0, false, len(items) == evidenceDrainPage
}

// ADR-0649
func (a *Agent) reportEvidence(health *proto.AgentHealth) {
	if len(health.CollectionChannels) == 0 || !a.evidence.ready {
		return
	}
	health.EvidenceProtocol = evidence.Protocol
	plan := a.evidencePlan(time.Now())
	health.EvidencePlanID = plan.ID
	rejected, full := plan.Rejected, a.evidence.full.Load()
	health.EvidencePlanRejected, health.EvidenceOutboxFull = &rejected, &full
}

func withoutEvidenceAddress(raw json.RawMessage) json.RawMessage {
	var reading evidence.Reading
	if json.Unmarshal(raw, &reading) != nil || reading.Device.IP == "" {
		return raw
	}
	reading.Device.IP = ""
	out, err := json.Marshal(reading)
	if err != nil {
		return raw
	}
	return out
}
