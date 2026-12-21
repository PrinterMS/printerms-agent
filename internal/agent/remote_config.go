package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/selfremove"
	"github.com/PrinterMS/printerms-agent/internal/selfupdate"
)

// ADR-0083
func (a *Agent) handleRemoteConfig(ctx context.Context, remote client.RemoteConfig) {
	if remote.Decommission {
		a.decommission(ctx)
		return
	}
	a.applyPendingTokenRotation(ctx, remote.TokenRotation)
	a.remoteConfigSeen.Store(true)
	a.applyEvidenceSwitch(ctx, remote)
	a.refreshModelDefinitions(ctx, remote.ModelDefinitionsDigest)
	a.refreshShadowDefinitions(ctx, remote.ModelDefinitionsShadowDigest)
	a.requestRemoteUpdate(ctx, remote.Update)
	if a.applyRemoteConfig(remote) && a.steadyStateStarted.Load() {
		a.log.Info("discovery scope or active role changed; starting immediate discovery sweep")
		go a.runDiscovery(ctx)
	}
	if remote.CommandDelivery != nil {
		a.receiveCommandDelivery(ctx, remote)
	}
	a.startDeviceWalks(ctx, remote.DeviceWalks)
}

// ADR-0084
func (a *Agent) applyPendingTokenRotation(ctx context.Context, rotation *client.RemoteTokenRotation) {
	if rotation == nil || rotation.Token == "" || a.cfg == nil {
		return
	}
	a.tokenRotationMu.Lock()
	defer a.tokenRotationMu.Unlock()

	oldToken := a.client.Token()
	if rotation.Token == oldToken {
		return
	}
	if err := a.saveToken(rotation.Token); err != nil {
		a.log.Error("token rotation persistence failed; keeping current credential", slog.String("error", err.Error()))
		return
	}
	a.client.SetToken(rotation.Token)
	if _, err := a.client.FetchConfig(ctx); err != nil {
		if errors.Is(err, client.ErrUnauthorized) && oldToken != "" {
			if rollbackErr := a.saveToken(oldToken); rollbackErr != nil {
				a.log.Error("token rotation rejected and credential rollback failed", slog.String("error", rollbackErr.Error()))
				return
			}
			a.client.SetToken(oldToken)
			a.log.Error("token rotation rejected; restored previous credential")
			return
		}
		a.log.Warn("token rotation saved; server confirmation will be retried", slog.String("error", err.Error()))
		return
	}
	a.log.Info("device token rotation completed")
}

func (a *Agent) refreshModelDefinitions(ctx context.Context, expectedDigest string) {
	if a.modelDefinitions == nil {
		return
	}
	fetch := a.client.FetchModelDefinitions
	if a.modelDefinitions.Hybrid() {
		fetch = a.client.FetchModelDefinitionsV2
	}
	a.refreshDefinitionChannel(ctx, expectedDigest, a.modelDefinitions, fetch, definitionChannelLogs{
		fetchFailed:  "model definition refresh failed; keeping compiled/last-known-good collectors",
		verifyFailed: "model definition verification failed; keeping compiled/last-known-good collectors",
		activated:    "signed model definitions activated",
	})
}

type definitionInstaller interface {
	Digest() string
	Install(raw []byte) (bool, error)
}

type definitionChannelLogs struct {
	fetchFailed, verifyFailed, activated string
}

func (a *Agent) refreshDefinitionChannel(ctx context.Context, expectedDigest string, store definitionInstaller,
	fetch func(context.Context, string) ([]byte, error), logs definitionChannelLogs) {
	if expectedDigest == "" || store.Digest() == expectedDigest {
		return
	}
	raw, err := fetch(ctx, expectedDigest)
	if err != nil {
		a.log.Warn(logs.fetchFailed, slog.String("error", err.Error()))
		return
	}
	changed, err := store.Install(raw)
	if err != nil {
		a.log.Error(logs.verifyFailed, slog.String("error", err.Error()))
		return
	}
	if changed {
		a.log.Info(logs.activated, slog.String("digest", expectedDigest))
	}
}

// ADR-0085 ADR-0087
func (a *Agent) refreshUpdateManifest(ctx context.Context, assignment *client.RemoteUpdate) {
	if a.updateManifests == nil || assignment == nil || assignment.ManifestDigest == "" ||
		assignment.TargetVersion == "" || assignment.ManifestSequence == 0 {
		return
	}
	if !a.updateRefreshMu.TryLock() {
		return
	}
	defer a.updateRefreshMu.Unlock()
	var previous *agentupdate.Status
	if a.updateStatus != nil {
		previous = a.updateStatus.Current()
	}
	if a.updateCommitted {
		return
	}
	retryKey := updateAssignmentKey(assignment)
	if a.updateRetry.waiting(retryKey, a.updateClock()) {
		return
	}
	defer a.finishUpdateAttempt(ctx, assignment, retryKey, previous)
	if !a.updateAllowed(assignment) {
		return
	}
	verified, ok := a.verifiedUpdateManifest(ctx, assignment)
	if !ok {
		return
	}
	var notBefore time.Time
	if verified != nil {
		notBefore = a.updateSoakEnd(verified)
	}
	if !a.updateDownloadDue(assignment, verified, notBefore) {
		return
	}
	a.stageAndInstallUpdate(ctx, assignment, verified, previous)
}

func (a *Agent) finishUpdateAttempt(ctx context.Context, assignment *client.RemoteUpdate, retryKey string, previous *agentupdate.Status) {
	if a.updateStatus == nil {
		return
	}
	current := a.updateStatus.Current()
	if current != nil && current.State == agentupdate.StateFailed &&
		current.TargetVersion == assignment.TargetVersion && current.ManifestSequence == assignment.ManifestSequence {
		delay := a.updateRetry.failed(retryKey, a.updateClock())
		a.log.Info("agent update attempt failed; retrying this assignment later",
			slog.String("target_version", assignment.TargetVersion),
			slog.String("failure_code", current.FailureCode),
			slog.Duration("retry_in", delay))
	}
	if current != nil && (previous == nil || !current.Equal(*previous)) {
		a.reportUpdateProgress(ctx)
	}
}

func (a *Agent) updateAllowed(assignment *client.RemoteUpdate) bool {
	if !a.cfg.AllowsManagedUpdates() {
		a.setUpdateStatus(agentupdate.StateBlockedByPolicy, assignment, "")
		a.log.Info("signed agent update skipped by local update policy",
			slog.String("target_version", assignment.TargetVersion))
		return false
	}
	blocked, err := selfupdate.RollbackBlocks(a.cfg.DataDir, assignment.TargetVersion, assignment.ManifestSequence)
	if err != nil {
		a.log.Error("read update rollback suppression; automatic update disabled", slog.String("error", err.Error()))
		return false
	}
	if blocked {
		a.setUpdateStatus(agentupdate.StateRolledBack, assignment, "")
		return false
	}
	return true
}

func (a *Agent) verifiedUpdateManifest(ctx context.Context, assignment *client.RemoteUpdate) (verified *agentupdate.Verified, ok bool) {
	verified = a.updateManifests.Current()
	manifestMatches := verified != nil && verified.EnvelopeDigest == assignment.ManifestDigest &&
		verified.Manifest.Version == assignment.TargetVersion &&
		verified.Manifest.Sequence == assignment.ManifestSequence
	if manifestMatches {
		return verified, true
	}
	fetch := a.client.FetchUpdateManifest
	if a.updateManifests.Hybrid() {
		fetch = a.client.FetchUpdateManifestV2
	}
	raw, err := fetch(ctx, assignment.ManifestDigest)
	if err != nil {
		a.setUpdateStatus(agentupdate.StateFailed, assignment, agentupdate.FailureManifestFetch)
		a.log.Warn("agent update manifest refresh failed; collection continues on the current binary",
			slog.String("error", err.Error()))
		return nil, false
	}
	changed, err := a.updateManifests.InstallAssigned(raw, assignment.TargetVersion, assignment.ManifestSequence)
	if err != nil {
		a.setUpdateStatus(agentupdate.StateFailed, assignment, agentupdate.FailureManifestVerify)
		a.log.Error("agent update manifest verification failed; collection continues on the current binary",
			slog.String("error", err.Error()))
		return nil, false
	}
	if changed {
		a.log.Info("signed agent update manifest staged for artifact download",
			slog.String("target_version", assignment.TargetVersion),
			slog.Uint64("manifest_sequence", assignment.ManifestSequence),
			slog.String("digest", assignment.ManifestDigest))
	}
	a.setUpdateStatus(agentupdate.StateManifestVerified, assignment, "")
	return a.updateManifests.Current(), true
}

// ADR-0085
func (a *Agent) updateDownloadDue(assignment *client.RemoteUpdate, verified *agentupdate.Verified, notBefore time.Time) bool {
	newer, err := agentupdate.IsNewerVersion(a.version, assignment.TargetVersion)
	if err != nil {
		a.setUpdateStatus(agentupdate.StateFailed, assignment, agentupdate.FailureVersionInvalid)
		a.log.Error("assigned update cannot be compared with the running binary; automatic update disabled",
			slog.String("error", err.Error()))
		return false
	}
	if !newer {
		if a.version == assignment.TargetVersion {
			if !a.updateHealthy.Load() {
				return false
			}
			a.setUpdateStatus(agentupdate.StateSucceeded, assignment, "")
		} else {
			a.setUpdateStatus(agentupdate.StateFailed, assignment, agentupdate.FailureVersionInvalid)
		}
		return false
	}
	if a.cfg.ImmutableRuntime() {
		a.setUpdateStatus(agentupdate.StateUpdateRequired, assignment, "")
		a.log.Warn("agent container update required; replace the immutable image through the container orchestrator",
			slog.String("running_version", a.version), slog.String("target_version", assignment.TargetVersion))
		return false
	}
	if verified == nil {
		a.setUpdateStatus(agentupdate.StateFailed, assignment, agentupdate.FailureManifestVerify)
		a.log.Error("verified update manifest became unavailable before artifact download")
		return false
	}
	if a.cfg.RequiresApproval() && !assignment.ManualRequest {
		a.setApprovalWaiting(assignment)
		return false
	}
	if a.updateClock().Before(notBefore) {
		a.setSoakWaiting(assignment, notBefore)
		return false
	}
	return true
}

func (a *Agent) stageAndInstallUpdate(ctx context.Context, assignment *client.RemoteUpdate, verified *agentupdate.Verified, previous *agentupdate.Status) {
	retry := previous != nil && previous.State == agentupdate.StateFailed &&
		previous.TargetVersion == assignment.TargetVersion && previous.ManifestSequence == assignment.ManifestSequence
	if current := a.updateStatus.Current(); retry || isUpdateWaitOverlay(current) {
		a.setUpdateStatus(agentupdate.StateManifestVerified, assignment, "")
	}
	a.reportUpdateProgress(ctx)
	path, err := a.client.DownloadUpdateCandidate(ctx, verified, a.updateClock(), runtime.GOOS, runtime.GOARCH, a.cfg.UpdateCandidateDir())
	if err != nil {
		failureCode := agentupdate.FailureArtifactDownload
		if agentupdate.IsIntegrityError(err) {
			failureCode = agentupdate.FailureArtifactIntegrity
		}
		a.setFailedUpdateStatus(assignment, failureCode, agentupdate.FailureDetail(err))
		a.log.Error("agent update artifact download failed; collection continues on the current binary",
			slog.String("error", err.Error()))
		return
	}
	a.setUpdateStatus(agentupdate.StateCandidateStaged, assignment, "")
	a.reportUpdateProgress(ctx)
	a.log.Info("agent update artifact verified and staged; awaiting privileged health-gated installation",
		slog.String("target_version", assignment.TargetVersion), slog.String("candidate_path", path))
	if !selfupdate.Supported() {
		return
	}
	a.setUpdateStatus(agentupdate.StateInstalling, assignment, "")
	a.reportUpdateProgress(ctx)
	staged, err := selfupdate.Stage(a.updatePlan)
	if err != nil {
		a.setFailedUpdateStatus(assignment, agentupdate.FailureInstall, agentupdate.FailureDetail(err))
		a.log.Error("privileged agent update helper rejected staging; collection continues",
			slog.String("error", err.Error()))
		return
	}
	if err := staged.Commit(); err != nil {
		a.setFailedUpdateStatus(assignment, agentupdate.FailureInstall, agentupdate.FailureDetail(err))
		a.log.Error("privileged agent update commit failed; collection continues",
			slog.String("error", err.Error()))
		return
	}
	a.updateCommitted = true
	a.log.Info("privileged agent update committed; service manager will enter probation")
}

// ADR-0085
func (a *Agent) updateSoakEnd(verified *agentupdate.Verified) time.Time {
	if a.updateFirstSeen == nil {
		a.updateFirstSeen = agentupdate.NewFirstSeenStore(filepath.Join(a.cfg.DataDir, agentupdate.FirstSeenFileName), a.updateClock).
			WithLogger(a.log)
	}
	firstSeen, err := a.updateFirstSeen.Record(verified.EnvelopeDigest)
	if err != nil {
		a.log.Warn("agent update first-seen time could not be saved; the soak restarts if the agent restarts",
			slog.String("error", err.Error()))
	}
	if firstSeen.IsZero() {
		firstSeen = a.updateClock()
	}
	return agentupdate.NotBefore(verified.IssuedAt, firstSeen)
}

// ADR-0085
func (a *Agent) setSoakWaiting(assignment *client.RemoteUpdate, notBefore time.Time) {
	if a.updateStatus == nil {
		return
	}
	current := a.updateStatus.Current()
	if err := a.updateStatus.SetTransient(agentupdate.StateSoakWaiting, assignment.TargetVersion, assignment.ManifestSequence, "", &notBefore); err != nil {
		a.log.Error("record agent update soak wait", slog.String("error", err.Error()))
		return
	}
	if current == nil || current.State != agentupdate.StateSoakWaiting || current.TargetVersion != assignment.TargetVersion ||
		current.ManifestSequence != assignment.ManifestSequence {
		a.log.Info("signed agent update verified; waiting out the 24 h security soak before download",
			slog.String("target_version", assignment.TargetVersion),
			slog.Time("not_before", notBefore))
	}
}

// ADR-0085
func (a *Agent) setApprovalWaiting(assignment *client.RemoteUpdate) {
	if a.updateStatus == nil {
		return
	}
	current := a.updateStatus.Current()
	if err := a.updateStatus.SetTransient(agentupdate.StateBlockedByPolicy, assignment.TargetVersion, assignment.ManifestSequence,
		agentupdate.DetailApprovalRequired, nil); err != nil {
		a.log.Error("record agent update approval wait", slog.String("error", err.Error()))
		return
	}
	if !isApprovalWait(current) || current.TargetVersion != assignment.TargetVersion ||
		current.ManifestSequence != assignment.ManifestSequence {
		a.log.Info("signed agent update verified; waiting for a member to request it in the app (updates.mode approval)",
			slog.String("target_version", assignment.TargetVersion))
	}
}

func isApprovalWait(status *agentupdate.Status) bool {
	return status != nil && status.State == agentupdate.StateBlockedByPolicy &&
		status.FailureDetail == agentupdate.DetailApprovalRequired
}

func isUpdateWaitOverlay(status *agentupdate.Status) bool {
	return status != nil && status.State == agentupdate.StateSoakWaiting || isApprovalWait(status)
}

// ADR-0085
func (a *Agent) setFailedUpdateStatus(assignment *client.RemoteUpdate, failureCode, detail string) {
	if a.updateStatus == nil || assignment == nil {
		return
	}
	if err := a.updateStatus.SetDetailed(agentupdate.StateFailed, assignment.TargetVersion, assignment.ManifestSequence, failureCode, detail); err != nil {
		a.log.Error("persist agent update status", slog.String("error", err.Error()))
	}
}

func (a *Agent) setUpdateStatus(state string, assignment *client.RemoteUpdate, failureCode string) {
	if a.updateStatus == nil || assignment == nil {
		return
	}
	if err := a.updateStatus.Set(state, assignment.TargetVersion, assignment.ManifestSequence, failureCode); err != nil {
		a.log.Error("persist agent update status", slog.String("error", err.Error()))
	}
}

func (a *Agent) refreshRemoteConfig(ctx context.Context) {
	remote, err := a.client.FetchConfig(ctx)
	if err != nil {
		return
	}
	a.handleRemoteConfig(ctx, remote)
}

// ADR-0083
func (a *Agent) decommission(ctx context.Context) {
	if !a.decommissioning.CompareAndSwap(false, true) {
		return
	}
	a.log.Warn("server ordered decommission: removing this agent from the device")
	abort := func(message string, err error) {
		a.decommissioning.Store(false)
		a.log.Error(message, slog.String("error", err.Error()))
	}

	exe, err := os.Executable()
	if err != nil {
		abort("decommission: cannot resolve own binary path; keeping control credential for retry", err)
		return
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		exe = resolved
	}
	dataDir, err := filepath.Abs(a.cfg.DataDir)
	if err != nil {
		abort("decommission: cannot resolve data directory; keeping control credential for retry", err)
		return
	}
	staged, err := selfremove.Stage(selfremove.Plan{BinaryPath: exe, ConfigPath: a.cfg.Path, DataDir: dataDir})
	if err != nil {
		abort("decommission: failed to stage local cleaner; keeping control credential for retry", err)
		return
	}
	if err := staged.Commit(); err != nil {
		abort("decommission: failed to commit local cleanup; keeping control credential for retry", err)
		return
	}

	ackCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	if err := a.client.AckDecommission(ackCtx); err != nil {
		a.log.Warn("decommission ack failed (continuing with staged local wipe)", slog.String("error", err.Error()))
	}
	cancel()

	if staged.HelperStopsProcess() {
		a.log.Info("decommission: privileged helper committed; waiting for intentional service stop")
		return
	}
	a.log.Info("decommission: local cleaner staged; exiting so it can finish removing the agent")
	os.Exit(0)
}

// ADR-0074
func (a *Agent) startSteadyState(ctx context.Context) {
	a.steadyStateStarted.Store(true)
	a.resumeCommandDelivery(ctx)
}

// ADR-0073 ADR-0074 ADR-0082
func (a *Agent) applyRemoteConfig(remote client.RemoteConfig) bool {
	pruneScope := false
	defer func() {
		if pruneScope {
			a.pruneOutOfScopeDevices()
		}
	}()
	a.remoteApplyMu.Lock()
	defer a.remoteApplyMu.Unlock()
	if !remote.ControlRequestedAt.IsZero() {
		if remote.ControlRequestedAt.Before(a.lastControlRequest) {
			return false
		}
		a.lastControlRequest = remote.ControlRequestedAt
	}
	a.roleGateMu.Lock()
	defer a.roleGateMu.Unlock()
	a.mu.Lock()
	previousRole := a.role
	_, policy := a.scopeSettings()
	capsCloudOptIns := policy != config.ScanRangePolicyOpen
	cloudAccepted, cidrsChanged, scopeStored, prune := a.applyRemoteScanRangesLocked(remote, policy)
	pruneScope = prune
	workScopeChanged := a.rememberWorkScope(cloudAccepted)
	if scopeStored && !workScopeChanged {
		a.workGate.CancelOperations()
	}
	intervalsChanged, collectionChanged := a.applyRemoteTierSettingsLocked(remote)
	discoveryPolicyChanged, localConnectorPolicyChanged := false, false
	if remote.Discovery != nil && remote.Discovery.WSDiscoveryEnabled != nil {
		localWSD := a.cfg != nil && a.cfg.WSDEnabled()
		discoveryPolicyChanged = applyCloudOptIn(*remote.Discovery.WSDiscoveryEnabled, localWSD, &a.remoteWSDEnabled, capsCloudOptIns)
	}
	if remote.LocalConnector != nil && remote.LocalConnector.IPPUSBEnabled != nil {
		localIPPUSB := a.cfg != nil && a.cfg.IPPUSBEnabled()
		localConnectorPolicyChanged = applyCloudOptIn(*remote.LocalConnector.IPPUSBEnabled, localIPPUSB, &a.remoteIPPUSBEnabled, capsCloudOptIns)
	}
	if remote.BillingAnchorDay >= 1 && remote.BillingAnchorDay <= 31 {
		a.anchorDay = remote.BillingAnchorDay
	}
	roleChanged := a.applyRemoteRoleLocked(remote)
	promoted := previousRole == roleStandby && a.role == roleActive
	a.mu.Unlock()
	workChanged := a.applyWorkAssignment(remote)
	if remote.AcceptGzip && a.client != nil {
		a.client.EnableGzip()
	}
	if intervalsChanged || collectionChanged || workChanged {
		a.reconfigBroadcast()
	}
	if roleChanged {
		a.log.Info("agent role changed", slog.String("role", remote.Role))
	}
	return cidrsChanged || promoted || discoveryPolicyChanged || localConnectorPolicyChanged || workChanged || (workScopeChanged && a.workGate.Snapshot(time.Now()).Required)
}

// ADR-0082
func (a *Agent) applyRemoteScanRangesLocked(remote client.RemoteConfig, policy string) (cloudAccepted []string, cidrsChanged, scopeStored, pruneScope bool) {
	cloudAccepted, rejected, unparsed := normalizeRemoteCIDRs(remote.CIDRs)
	previousScope := a.effectiveScope.Load()
	if len(remote.CIDRs) == 0 {
		return cloudAccepted, false, false, false
	}
	used, capped := capRemoteCIDRs(cloudAccepted, policy, a.localAllowance(previousScope))
	used, overBudget := budgetRemoteCIDRs(used)
	capped = append(capped, overBudget...)
	for _, entry := range capped {
		rejected = appendReportedCIDR(rejected, entry)
	}
	if !slices.Equal(a.remoteRejected, rejected) || a.remoteUnparsed != unparsed {
		if len(rejected) > 0 || unparsed > 0 {
			a.log.Warn("cloud scan ranges refused by the cloud scan-range rule or the local remote_config.scan_ranges policy are not scanned",
				slog.Any("refused", rejected), slog.Int("unparsed", unparsed), slog.String("policy", policy))
		}
		a.remoteRejected, a.remoteUnparsed = rejected, unparsed
	}
	if unparsed >= len(remote.CIDRs) {
		return cloudAccepted, false, false, false
	}
	next := used
	if next == nil {
		next = []string{}
	}
	if a.remoteCIDRs != nil && !slices.Equal(a.remoteCIDRs, next) {
		cidrsChanged = true
	}
	if a.remoteCIDRs == nil || !slices.Equal(a.remoteCIDRs, next) {
		pruneScope = a.adoptRemoteScopeLocked(next, policy, previousScope)
		scopeStored = true
	}
	return cloudAccepted, cidrsChanged, scopeStored, pruneScope
}

// ADR-0082
func (a *Agent) adoptRemoteScopeLocked(next []string, policy string, previousScope *effectiveScope) bool {
	if policy == config.ScanRangePolicyOpen {
		if _, outside := capRemoteCIDRs(next, config.ScanRangePolicyBounded, a.localAllowance(previousScope)); len(outside) > 0 && a.log != nil {
			a.log.Info("cloud scan ranges reach beyond this computer's own networks; set remote_config.scan_ranges to bounded in agent.json to refuse them",
				slog.Any("ranges", outside))
		}
	}
	if a.cfg != nil && len(next) > 0 {
		if ignored := uncoveredScanRanges(a.cfg.CIDRs, next); len(ignored) > 0 {
			a.log.Warn("agent.json cidrs outside the cloud-managed scope are not scanned; add them under Figyelt hálózatok in PrinterMS",
				slog.Any("ignored", ignored))
		}
	}
	a.remoteCIDRs = next
	a.storeEffectiveScopeLocked()
	current := a.effectiveScope.Load()
	return previousScope == nil || !slices.Equal(previousScope.cidrs, current.cidrs)
}

func (a *Agent) applyRemoteTierSettingsLocked(remote client.RemoteConfig) (intervalsChanged, collectionChanged bool) {
	if remote.Intervals != nil {
		normalizedIntervals := normalizeRemoteIntervals(*remote.Intervals)
		if normalizedIntervals != a.remoteIntervals {
			a.remoteIntervals = normalizedIntervals
			intervalsChanged = true
		}
	}
	nextCollection := collectionPolicy{}
	if remote.Collection != nil {
		nextCollection = normalizeRemoteCollection(*remote.Collection)
	}
	if nextCollection != a.collectionPolicy {
		a.collectionPolicy = nextCollection
		collectionChanged = true
	}
	return intervalsChanged, collectionChanged
}

// ADR-0082
func applyCloudOptIn(next, local bool, override **bool, caps bool) bool {
	previous := local
	if *override != nil {
		previous = **override
	}
	if next && caps {
		*override, next = nil, local
	} else {
		*override = &next
	}
	return previous != next
}

// ADR-0074
func (a *Agent) applyRemoteRoleLocked(remote client.RemoteConfig) bool {
	normalizedRole := normalizeRemoteRole(remote.Role)
	if normalizedRole == "" || normalizedRole == a.role {
		return false
	}
	a.role = normalizedRole
	if a.cfg != nil {
		persistedRole := a.role
		if a.workGate.Snapshot(time.Now()).Required || remote.WorkAssignmentRequired || remote.WorkAssignment != nil {
			persistedRole = roleStandby
		}
		if err := a.cfg.SaveAgentRole(persistedRole); err != nil {
			a.log.Warn("persist agent role failed; current assignment remains in memory until restart",
				slog.String("role", a.role), slog.String("error", err.Error()))
		}
	}
	return true
}

func normalizeRemoteCollection(collection client.RemoteCollection) collectionPolicy {
	disabled := func(value *bool) bool { return value != nil && !*value }
	return collectionPolicy{
		countersDisabled:       disabled(collection.CountersEnabled),
		suppliesDisabled:       disabled(collection.SuppliesEnabled),
		errorsDisabled:         disabled(collection.ErrorsEnabled),
		legacyCountersDisabled: disabled(collection.LegacyCounters),
	}
}

// ADR-0649
func (a *Agent) legacyCountersSuppressed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.collectionPolicy.legacyCountersDisabled
}

func (a *Agent) collectionEnabled(tier string) bool {
	a.mu.Lock()
	policy := a.collectionPolicy
	a.mu.Unlock()
	switch tier {
	case tierCounters:
		return !policy.countersDisabled
	case tierSupplies:
		return !policy.suppliesDisabled
	case tierStatus:
		return !policy.errorsDisabled
	default:
		return true
	}
}

func normalizeRemoteCIDRs(values []string) (cloudAccepted, rejected []string, unparsed int) {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		canonical, allowed, _ := config.CloudScanRange(value)
		if canonical == "" {
			unparsed++
			continue
		}
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		if allowed {
			cloudAccepted = append(cloudAccepted, canonical)
			continue
		}
		rejected = appendReportedCIDR(rejected, canonical)
	}
	return cloudAccepted, rejected, unparsed
}

func appendReportedCIDR(list []string, entry string) []string {
	if len(list) >= proto.MaxPostureRejectedCIDRs || len(entry) > proto.MaxPostureCIDRBytes || slices.Contains(list, entry) {
		return list
	}
	return append(list, entry)
}

// ADR-0082
func capRemoteCIDRs(cloudAccepted []string, policy string, local []string) (used, capped []string) {
	switch policy {
	case config.ScanRangePolicyOpen:
		return slices.Clone(cloudAccepted), nil
	case config.ScanRangePolicyBounded:
		bounds := make([]netip.Prefix, 0, len(local))
		for _, raw := range local {
			if prefix, ok := scanRangePrefix(strings.TrimSpace(raw)); ok {
				bounds = append(bounds, config.UnmapScanPrefix(prefix).Masked())
			}
		}
		for _, entry := range cloudAccepted {
			item, ok := scanRangePrefix(entry)
			inside := ok && slices.ContainsFunc(bounds, func(bound netip.Prefix) bool {
				return bound.Bits() <= item.Bits() && bound.Contains(item.Addr())
			})
			if inside {
				used = append(used, entry)
			} else {
				capped = append(capped, entry)
			}
		}
		return used, capped
	default:
		return nil, slices.Clone(cloudAccepted)
	}
}

// ADR-0082
const maxCloudScanAddresses = 1 << 16

// ADR-0082
func budgetRemoteCIDRs(entries []string) (kept, overBudget []string) {
	total := uint64(0)
	for _, entry := range entries {
		size := scanRangeAddresses(entry)
		if size > maxCloudScanAddresses-total {
			overBudget = append(overBudget, entry)
			continue
		}
		total += size
		kept = append(kept, entry)
	}
	return kept, overBudget
}

func scanRangeAddresses(entry string) uint64 {
	prefix, ok := scanRangePrefix(entry)
	if !ok {
		return math.MaxUint64
	}
	prefix = config.UnmapScanPrefix(prefix)
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits >= 63 {
		return math.MaxUint64
	}
	return uint64(1) << hostBits
}

func (a *Agent) localAllowance(scope *effectiveScope) []string {
	if scope != nil {
		return scope.fallback
	}
	return a.configuredFallback()
}

func uncoveredScanRanges(local, scope []string) []string {
	prefixes := make([]netip.Prefix, 0, len(scope))
	for _, raw := range scope {
		if prefix, ok := scanRangePrefix(raw); ok {
			prefixes = append(prefixes, prefix)
		}
	}
	var uncovered []string
	for _, raw := range local {
		item, ok := scanRangePrefix(strings.TrimSpace(raw))
		if !ok {
			continue
		}
		if !slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Bits() <= item.Bits() && p.Contains(item.Addr()) }) {
			uncovered = append(uncovered, strings.TrimSpace(raw))
		}
	}
	return uncovered
}

func scanRangePrefix(raw string) (netip.Prefix, bool) {
	if address, err := netip.ParseAddr(raw); err == nil {
		address = address.Unmap().WithZone("")
		return netip.PrefixFrom(address, address.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, false
	}
	return prefix.Masked(), true
}

func normalizeRemoteRole(value string) string {
	role := strings.TrimSpace(value)
	if role == roleActive || role == roleStandby {
		return role
	}
	return ""
}

func normalizeRemoteIntervals(intervals client.RemoteIntervals) client.RemoteIntervals {
	intervals.CountersMinutes = clampOptionalMinutes(
		intervals.CountersMinutes, config.MinCounterIntervalMinutes, config.MaxCounterIntervalMinutes)
	intervals.SuppliesMinutes = clampOptionalMinutes(
		intervals.SuppliesMinutes, config.MinSupplyIntervalMinutes, config.MaxSupplyIntervalMinutes)
	intervals.StatusMinutes = clampOptionalMinutes(
		intervals.StatusMinutes, config.MinStatusIntervalMinutes, config.MaxStatusIntervalMinutes)
	intervals.HeartbeatMinutes = clampOptionalMinutes(
		intervals.HeartbeatMinutes, config.MinHeartbeatIntervalMinutes, config.MaxHeartbeatIntervalMinutes)
	intervals.DiscoveryMinutes = clampOptionalMinutes(
		intervals.DiscoveryMinutes, config.MinDiscoveryIntervalMinutes, config.MaxDiscoveryIntervalMinutes)
	intervals.ReportTime = normalizeRemoteReportTime(intervals.ReportTime)
	intervals.Timezone = normalizeRemoteTimezone(intervals.Timezone)
	return intervals
}

func normalizeRemoteReportTime(value string) string {
	hour, minute, ok := parseReportTime(value)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%02d:%02d", hour, minute)
}

func normalizeRemoteTimezone(value string) string {
	const maximumTimezoneLength = 128

	timezone := strings.TrimSpace(value)
	if timezone == "" || len(timezone) > maximumTimezoneLength {
		return ""
	}
	if _, err := time.LoadLocation(timezone); err != nil {
		return ""
	}
	return timezone
}

func clampOptionalMinutes(value, minimum, maximum int) int {
	if value <= 0 {
		return 0
	}
	return min(max(value, minimum), maximum)
}
