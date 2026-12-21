package agent

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/devicewalk"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const (
	deviceWalkProtocol    = 1
	deviceWalkBudget      = 5 * time.Minute
	deviceWalkPause       = 20 * time.Millisecond
	deviceWalkRepetitions = 10
	deviceWalkMemory      = 64
	oidHrPrinterStatus    = "1.3.6.1.2.1.25.3.5.1.1.1"
)

const (
	walkFailDisabled         = "disabled"
	walkFailStandby          = "standby"
	walkFailDeviceNotFound   = "device_not_found"
	walkFailSNMPUnavailable  = "snmp_unavailable"
	walkFailNotOwner         = "not_owner"
	walkFailSNMPUnreachable  = "snmp_unreachable"
	walkFailIdentityMismatch = "identity_mismatch"
	walkFailNothingCollected = "nothing_collected"
	walkFailWalkFailed       = "walk_failed"
	walkFailRejectedScope    = "rejected_scope"
	// ADR-0539
	walkRetryLater = "retry_later"
)

var walkRequestIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ADR-0539
type deviceWalkState struct {
	running  sync.Mutex
	mu       sync.Mutex
	finished []string
}

func (s *deviceWalkState) done(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.finished, id)
}

func (s *deviceWalkState) markDone(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finished = append(s.finished, id)
	if len(s.finished) > deviceWalkMemory {
		s.finished = s.finished[len(s.finished)-deviceWalkMemory:]
	}
}

// ADR-0539
func (a *Agent) startDeviceWalks(ctx context.Context, walks []client.RemoteDeviceWalk) {
	if len(walks) == 0 {
		return
	}
	request := walks[0]
	if !validDeviceWalkRequest(request) {
		a.log.Warn("ignoring malformed device walk request")
		return
	}
	if a.deviceWalks.done(request.RequestID) || !a.deviceWalks.running.TryLock() {
		return
	}
	go func() {
		defer a.deviceWalks.running.Unlock()
		a.runDeviceWalk(ctx, request)
	}()
}

// ADR-0539
func (a *Agent) runDeviceWalk(ctx context.Context, request client.RemoteDeviceWalk) {
	upload, reason := a.performDeviceWalk(ctx, request)
	if ctx.Err() != nil {
		return
	}
	if reason == walkRetryLater {
		a.log.Info("device walk deferred: printer did not answer or was busy; the server offers it again later",
			slog.String("request", request.RequestID))
		return
	}
	if reason != "" {
		a.log.Info("device walk not performed", slog.String("request", request.RequestID), slog.String("reason", reason))
		if err := a.client.ReportDeviceWalkFailure(ctx, request.RequestID, reason); err != nil {
			a.log.Warn("device walk failure report not delivered", slog.String("error", err.Error()))
			return
		}
		a.deviceWalks.markDone(request.RequestID)
		return
	}
	if err := a.client.UploadDeviceWalk(ctx, request.RequestID, upload); err != nil {
		a.log.Warn("device walk upload failed", slog.String("request", request.RequestID), slog.String("error", err.Error()))
		if errors.Is(err, client.ErrRejected) {
			a.deviceWalks.markDone(request.RequestID)
		}
		return
	}
	a.deviceWalks.markDone(request.RequestID)
	a.log.Info("device walk uploaded", slog.String("request", request.RequestID))
}

// ADR-0539
func (a *Agent) performDeviceWalk(ctx context.Context, request client.RemoteDeviceWalk) (client.DeviceWalkUpload, string) {
	if !a.cfg.AllowsDeviceWalks() {
		return client.DeviceWalkUpload{}, walkFailDisabled
	}
	if a.currentRole() == roleStandby {
		return client.DeviceWalkUpload{}, walkFailStandby
	}
	if request.Serial == "" {
		return a.performUnidentifiedWalk(ctx, request)
	}
	registered := a.deviceBySerial(request.Serial, request.Manufacturer)
	if registered == nil {
		return client.DeviceWalkUpload{}, walkFailDeviceNotFound
	}
	registered.ioMu.Lock()
	defer registered.ioMu.Unlock()
	d := registered.pollCopy()
	if !d.canPollSNMP() {
		return client.DeviceWalkUpload{}, walkFailSNMPUnavailable
	}
	if !d.effectiveIPPTarget().IsIPPUSB() && !a.inEffectiveScope(d.host) {
		return client.DeviceWalkUpload{}, walkFailRejectedScope
	}
	workCtx, cancelWork, err := a.beginDeviceWork(ctx, d)
	if err != nil {
		return client.DeviceWalkUpload{}, walkFailNotOwner
	}
	defer cancelWork()
	walkCtx, cancel := context.WithTimeout(workCtx, deviceWalkBudget)
	defer cancel()
	sess, err := a.dialDeviceWalk(walkCtx, d, a.guardOptions(boundary.Enforce, d.sysObjectID, true))
	if err != nil {
		return client.DeviceWalkUpload{}, walkFailSNMPUnreachable
	}
	defer func() { _ = sess.Close() }()
	proof := a.proveIdentity(sess, d, a.collectorPlanFor(d))
	return a.walkFixture(walkCtx, sess, proof, devicewalk.Identity{
		Manufacturer: d.manufacturer, Model: d.model, Firmware: d.firmware, Serial: d.serial, SysObjectID: d.sysObjectID,
	}, request.RequestID)
}

func validDeviceWalkRequest(request client.RemoteDeviceWalk) bool {
	if !walkRequestIDPattern.MatchString(request.RequestID) || len(request.Serial) > 128 {
		return false
	}
	if request.Serial != "" {
		return true
	}
	address, err := netip.ParseAddr(request.Host)
	return err == nil && address.Is4() && address.String() == request.Host &&
		request.SysObjectID != "" && proto.ValidSysObjectID(request.SysObjectID)
}

func (a *Agent) walkFixture(
	ctx context.Context, sess snmp.Session, proof identityProof, identity devicewalk.Identity, requestID string,
) (client.DeviceWalkUpload, string) {
	switch proof {
	case identityUnreadable:
		return client.DeviceWalkUpload{}, walkRetryLater
	case identityMismatch:
		return client.DeviceWalkUpload{}, walkFailIdentityMismatch
	}
	if printerBusy(sess) {
		return client.DeviceWalkUpload{}, walkRetryLater
	}
	fixture, stats, err := devicewalk.Walk(ctx, sess, identity, "field-walk-"+requestID[:16], time.Now())
	switch {
	case errors.Is(err, devicewalk.ErrNothingCollected):
		return client.DeviceWalkUpload{}, walkFailNothingCollected
	case err != nil:
		a.log.Warn("device walk failed", slog.String("error", err.Error()))
		return client.DeviceWalkUpload{}, walkFailWalkFailed
	}
	return client.DeviceWalkUpload{Stats: stats, Fixture: fixture}, ""
}

func (a *Agent) deviceBySerial(serial, manufacturer string) *device {
	for _, d := range a.snapshotDevices() {
		d.stateMu.Lock()
		matches := d.serial == serial && (manufacturer == "" ||
			strings.EqualFold(strings.TrimSpace(d.manufacturer), strings.TrimSpace(manufacturer)))
		d.stateMu.Unlock()
		if matches {
			return d
		}
	}
	return nil
}

func (a *Agent) dialDeviceWalk(ctx context.Context, d *device, opts boundary.Options) (snmp.Session, error) {
	cfg := a.snmpConfig(d)
	cfg.MaxRepetitions, cfg.RequestPause = deviceWalkRepetitions, deviceWalkPause
	return a.dialGuarded(ctx, d, opts, cfg)
}

func printerBusy(sess snmp.Session) bool {
	pdus, err := sess.Get([]string{oidHrPrinterStatus})
	if err != nil {
		return false
	}
	for _, pdu := range pdus {
		if pdu.IsInt && (pdu.Int == 4 || pdu.Int == 5) {
			return true
		}
	}
	return false
}
