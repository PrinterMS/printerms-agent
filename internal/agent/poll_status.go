package agent

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func (a *Agent) pollStatus(ctx context.Context) {
	if a.currentRole() == roleStandby || !a.collectionEnabled(tierStatus) {
		return
	}
	a.pollStatusFor(ctx, a.snapshotDevices(), false)
}

// ADR-0080
func (a *Agent) pollStatusFor(ctx context.Context, devs []*device, force bool) {
	if !a.collectionEnabled(tierStatus) {
		return
	}
	includePageCount := a.collectionEnabled(tierCounters)
	sink := statusPollSink{now: time.Now().UTC(), includePageCount: includePageCount}
	now := sink.now
	results := pollEach(ctx, devs, func(registered *device) (statusPollResult, bool) {
		return a.collectDeviceStatus(ctx, registered, force, &sink)
	})
	for part := range slices.Chunk(results, proto.MaxBatchDevices) {
		statuses := make([]proto.DeviceStatus, 0, len(part))
		for i := range part {
			statuses = append(statuses, part[i].status)
		}
		if !a.enqueue(proto.TelemetryBatch{Kind: proto.KindStatus, BatchID: a.newBatchID(), CapturedAt: now, Statuses: statuses}) {
			continue
		}
		sentAt := time.Now()
		for i := range part {
			fp := part[i].fp
			part[i].device.update(func(d *device) { d.lastStatusFP, d.lastStatusSent = fp, sentAt })
		}
	}
	a.enqueueCapabilities(sink.capabilities)
	if sink.identityProven {
		a.persistKnownDevicesIfDue(now)
	}
	if len(sink.counterCatchups) > 0 {
		a.pollCountersFor(ctx, sink.counterCatchups, true)
	}
	if len(sink.supplyCatchups) > 0 {
		a.pollSuppliesFor(ctx, sink.supplyCatchups, true)
	}
}

type statusPollResult struct {
	device *device
	status proto.DeviceStatus
	fp     string
}

type statusPollSink struct {
	now              time.Time
	includePageCount bool
	mu               sync.Mutex
	capabilities     []capabilityObservation
	counterCatchups  []*device
	supplyCatchups   []*device
	identityProven   bool
}

// ADR-0080
func (a *Agent) collectDeviceStatus(ctx context.Context, registered *device, force bool, sink *statusPollSink) (statusPollResult, bool) {
	now, includePageCount := sink.now, sink.includePageCount
	poll, ok := a.openDevicePoll(ctx, registered)
	if !ok {
		return statusPollResult{}, false
	}
	defer poll.release()
	d := poll.dev
	ctx, plan := poll.ctx, poll.plan
	var st snmp.Status
	ippIdentityProven, snmpIdentityProven := poll.ippIdentityProven, poll.snmpIdentityProven
	var ippSnapshot printeripp.Snapshot
	ippAvailable := false
	snmpErr := poll.snmpErr
	if poll.sess != nil {
		st, snmpErr = snmp.CollectStatusWithDefinitions(
			poll.sess, plan.errorStrategy, plan.scalarErrors, plan.indexedError,
		)
	}
	if snapshot, queryErr := a.queryStatusIPP(ctx, d); queryErr == nil {
		ippSnapshot, ippAvailable = snapshot, true
	}
	if !snmpIdentityProven && !ippIdentityProven && !ippAvailable {
		return statusPollResult{}, false
	}
	d.update(func(d *device) { d.lastSeenAt = now })
	sink.mu.Lock()
	sink.identityProven = true
	if d.counterCatchupPending {
		sink.counterCatchups = append(sink.counterCatchups, registered)
	}
	if d.supplyCatchupPending {
		sink.supplyCatchups = append(sink.supplyCatchups, registered)
	}
	sink.mu.Unlock()
	capability := errorCapability(d, st, snmpErr, now)
	capability.DefinitionVersion = plan.definitionVersion
	if ippAvailable {
		capability = errorCapabilityWithIPP(d, st, snmpErr, snmpIdentityProven, ippSnapshot, now)
		if capability.Source != proto.CapabilitySourceIPP && capability.Source != proto.CapabilitySourceCombined {
			capability.DefinitionVersion = plan.definitionVersion
		}
	}
	if observation, ok := pendingCapabilityLocked(d, capability); ok {
		sink.mu.Lock()
		sink.capabilities = append(sink.capabilities, observation)
		sink.mu.Unlock()
	}
	if snmpErr != nil && !ippAvailable {
		return statusPollResult{}, false
	}
	status := st
	if snmpErr != nil {
		status = snmp.Status{}
	}
	operationalState := status.PrinterStatus
	if ippAvailable && (operationalState == "" || operationalState == "unknown") {
		operationalState = ippSnapshot.State
	}
	s := buildDeviceStatus(d.ref(), now, status, includePageCount, ippAvailable, ippSnapshot)
	if snmpErr != nil && operationalState == "" && !ippSnapshot.ReasonsComplete {
		return statusPollResult{}, false
	}
	fp := fingerprintStatus(s)
	if !force && fp == d.lastStatusFP && time.Since(d.lastStatusSent) < statusResendInterval {
		return statusPollResult{}, false
	}
	return statusPollResult{device: d, status: s, fp: fp}, true
}

func buildDeviceStatus(ref proto.DeviceRef, now time.Time, status snmp.Status, includePageCount, ippAvailable bool, ippSnapshot printeripp.Snapshot) proto.DeviceStatus {
	s := proto.DeviceStatus{
		Device: ref, CapturedAt: now, PageCountTotal: status.PageTotal,
		Detail: status.ConsoleText, AlertsCollected: status.AlertsOK,
	}
	if !includePageCount {
		s.PageCountTotal = nil
	}
	if status.AlertsOK {
		s.AlertSourcesCollected = append(s.AlertSourcesCollected, proto.AlertSourcePrinterMIB)
	}
	if status.VendorErrorsAvailable {
		s.AlertSourcesCollected = append(s.AlertSourcesCollected, proto.AlertSourceVendorScalar)
	}
	if ippAvailable && ippSnapshot.ReasonsComplete {
		s.AlertSourcesCollected = append(s.AlertSourcesCollected, proto.AlertSourceIPP)
	}
	if len(status.ErrorBits) > 0 {
		s.ErrorBits = strings.Join(status.ErrorBits, ",")
	}
	for _, al := range status.Alerts {
		s.Alerts = append(s.Alerts, proto.StatusAlert{
			Source: proto.AlertSourcePrinterMIB, Index: al.Index,
			Severity: al.Severity, Training: al.Training, Group: al.Group,
			Code: al.Code, Description: al.Description,
		})
	}
	for _, fault := range status.VendorFaults {
		s.Alerts = append(s.Alerts, proto.StatusAlert{
			Source: proto.AlertSourceVendorScalar, Index: fault.Key, Description: fault.Description,
		})
	}
	if ippAvailable && ippSnapshot.ReasonsComplete {
		for _, reason := range ippSnapshot.Reasons {
			s.Alerts = append(s.Alerts, proto.StatusAlert{
				Source: proto.AlertSourceIPP, Index: reason.Keyword,
				Severity: reason.Severity, Description: reason.Keyword,
			})
		}
	}
	return s
}
