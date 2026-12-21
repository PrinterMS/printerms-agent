package agent

import (
	"context"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/selfupdate"
	"github.com/PrinterMS/printerms-agent/internal/worklease"
)

const heartbeatProofFile = "last_authenticated_heartbeat"

// ADR-0078
func (a *Agent) sendInitialHeartbeat(ctx context.Context, wait func(context.Context, time.Duration) bool) {
	for attempt := range initialHeartbeatAttempts {
		attemptCtx, cancel := context.WithTimeout(ctx, initialHeartbeatAttemptTimeout)
		healthy := a.sendHeartbeatAttempt(attemptCtx)
		cancel()
		if healthy || attempt == initialHeartbeatAttempts-1 {
			return
		}
		delay := initialHeartbeatRetryDelay << attempt
		a.log.Warn("initial authenticated heartbeat will be retried",
			slog.Int("attempt", attempt+1), slog.Duration("retryIn", delay))
		if !wait(ctx, delay) {
			return
		}
	}
}

func (a *Agent) sendHeartbeat(ctx context.Context) {
	_ = a.sendHeartbeatAttempt(ctx)
}

// ADR-0078
func (a *Agent) sendHeartbeatAttempt(ctx context.Context) bool {
	if !a.heartbeatMu.TryLock() {
		return false
	}
	defer a.heartbeatMu.Unlock()
	defer a.publishStatus()
	a.forwardUpdateApproval(ctx)
	remote, err := a.client.Heartbeat(ctx, a.heartbeatHealth())
	a.recordHeartbeatAttempt(err)
	if err != nil {
		a.log.Warn("heartbeat failed", slog.String("error", err.Error()))
		return false
	}
	if a.cfg == nil {
		a.handleRemoteConfig(ctx, remote)
		return false
	}
	heartbeatProof := []byte(time.Now().UTC().Format(time.RFC3339Nano) + "\n")
	if proofErr := atomicfile.WritePrivate(filepath.Join(a.cfg.DataDir, heartbeatProofFile), heartbeatProof); proofErr != nil {
		a.log.Error("persist authenticated heartbeat proof", slog.String("error", proofErr.Error()))
		a.updateHealthy.Store(false)
		a.handleRemoteConfig(ctx, remote)
		return false
	}
	a.authenticatedHeartbeatSeen.Store(true)
	if marked, markErr := selfupdate.MarkHealthy(a.cfg.DataDir, a.version); markErr != nil {
		a.log.Error("acknowledge update probation heartbeat", slog.String("error", markErr.Error()))
		a.updateHealthy.Store(false)
	} else {
		a.updateHealthy.Store(true)
		if marked {
			a.log.Info("updated agent completed authenticated heartbeat probation", slog.String("version", a.version))
		}
	}
	a.protectStoredToken()
	a.handleRemoteConfig(ctx, remote)
	return true
}

// ADR-0078
func (a *Agent) heartbeatHealth() *proto.AgentHealth {
	a.mu.Lock()
	deviceCount := len(a.devices)
	rejected := slices.Clone(a.remoteRejected)
	unparsed := min(a.remoteUnparsed, proto.MaxPostureCount)
	a.mu.Unlock()
	supported := a.supportsSelfUpdate()
	health := &proto.AgentHealth{DiscoveryState: a.discoveryHealthState(), DeviceCount: &deviceCount, SelfUpdateSupported: &supported,
		WorkAssignmentProtocol: worklease.Protocol, WorkAssignmentReady: a.workLeaseDurable.Load() && a.workGate.UnleasedDrained()}
	_, policy := a.scopeSettings()
	outOfScope := int(min(a.outOfScopeDevices.Load(), proto.MaxPostureCount))
	health.SecurityProtocol = proto.PostureSecurityProtocol
	health.ScanRangePolicy = policy
	health.RejectedCIDRs = rejected
	health.RejectedCIDRsUnparsed = &unparsed
	health.OutOfScopeDevices = &outOfScope
	if a.cfg != nil {
		health.UpdateMode = a.cfg.UpdateMode()
		health.SNMPMinVersion = string(a.cfg.SNMPMinVersion())
		weakV3Crypto := a.cfg.SNMP.AllowWeakV3Crypto
		health.SNMPWeakV3Crypto = &weakV3Crypto
	}
	health.TokenStorage = a.tokenStorage()
	dpapiRead := config.TokenDPAPIReadable()
	health.TokenDPAPIRead = &dpapiRead
	if a.cfg.AllowsDeviceWalks() {
		health.DeviceWalkProtocol = deviceWalkProtocol
	}
	health.UnidentifiedPrinterProtocol = proto.UnidentifiedPrinterProtocolVersion
	if a.cfg.ReportPrinterAddress() {
		health.UnidentifiedPrinters = a.unidentifiedHealth()
	}
	a.reportBoundary(health)
	a.reportEvidence(health)
	if a.shadowDefinitions != nil {
		health.ModelDefinitionShadowProtocol = proto.ShadowProtocol
	}
	health.UpdateManifestEnvelopeProtocol, health.ModelDefinitionEnvelopeProtocol = a.envelopeProtocols()
	health.CounterIntervalMinMinutes = config.MinCounterIntervalMinutes
	a.reportDesktopIntegration(health)
	if a.cfg != nil {
		health.LocalCIDRs = config.RequestableScanRanges(a.cfg.CIDRs)
	}
	if inbox := a.deliveryInbox(); inbox != nil {
		health.CommandDeliveryProtocol = 1
		health.CommandDeliveryAck = inbox.Ack()
	}
	if a.updateStatus != nil {
		if status := a.updateStatus.Current(); status != nil {
			health.Update = &proto.AgentUpdateHealth{
				State: status.State, TargetVersion: status.TargetVersion,
				ManifestSequence: status.ManifestSequence, FailureCode: status.FailureCode,
				FailureDetail: status.FailureDetail,
			}
			if status.NotBefore != nil {
				health.Update.NotBefore = status.NotBefore.UTC().Format(time.RFC3339)
			}
		}
	}
	stats, err := a.queue.Stats()
	if err != nil {
		a.log.Warn("cannot read outbox health", slog.String("error", err.Error()))
		return health
	}
	pending := stats.PendingBatches
	deadLetters := stats.DeadLetterBatches
	storedBytes := stats.TotalBytes()
	capacityReached := a.outboxCapacityBlocked.Load() || stats.TotalBatches() >= generalOutboxMaxBatches ||
		storedBytes >= generalOutboxMaxBytes
	health.OutboxPendingBatches = &pending
	health.OutboxDeadLetterBatches = &deadLetters
	health.OutboxStoredBytes = &storedBytes
	health.OutboxCapacityReached = &capacityReached

	return health
}
