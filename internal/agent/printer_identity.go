package agent

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func (a *Agent) dial(ctx context.Context, d *device) (snmp.Session, error) {
	opts := a.guardOptions(boundary.Audit, d.sysObjectID, true)
	if a.dialFn != nil {
		return a.dialGuarded(ctx, d, opts, snmp.Config{})
	}
	return a.dialGuarded(ctx, d, opts, a.snmpConfig(d))
}

func (a *Agent) snmpConfig(d *device) snmp.Config {
	return snmp.Config{
		Host: d.host, Version: d.version, Community: d.community, V3: a.cfg.SNMP.V3,
		Timeout: a.cfg.SNMPTimeout(), Retries: a.cfg.SNMP.Retries,
	}
}

// ADR-0080
func (d *device) canPollSNMP() bool {
	return d.identitySource != discovery.IdentitySourceIPP || d.snmpAvailable
}

func (a *Agent) initialIPPIdentity(ctx context.Context, d *device) (bool, error) {
	if d.identitySource != discovery.IdentitySourceIPP {
		return false, nil
	}
	if a.cfg != nil && !a.cfg.IPPEnabled() {
		return false, errors.New("IPP collector is disabled by configuration")
	}
	var snapshot printeripp.Snapshot
	var err error
	switch {
	case a.ippQueryFn != nil:
		snapshot, err = a.ippQueryFn(ctx, d.host, d.serial)
	case a.ippTargetDiscoverFn != nil:
		snapshot, err = a.ippTargetDiscoverFn(ctx, d.effectiveIPPTarget())
	default:
		err = errors.New("IPP identity collector is disabled")
	}
	if err != nil {
		return false, err
	}
	if snapshot.Serial != d.serial {
		return false, fmt.Errorf("IPP identity mismatch: expected %q, got %q", d.serial, snapshot.Serial)
	}
	return true, nil
}

func (d *device) effectiveIPPTarget() printeripp.Target {
	target := d.ippTarget
	if target.IsZero() || target.Host != d.host {
		target = printeripp.Target{Host: d.host}
	}
	return target
}

const ippRefusedBackoff = 6 * time.Hour

const wsaeConnRefused = syscall.Errno(10061)

var errIPPBackoff = errors.New("IPP status skipped: the printer refused IPP connections recently")

// ADR-0080
func (a *Agent) queryStatusIPP(ctx context.Context, d *device) (printeripp.Snapshot, error) {
	ippIdentity := d.identitySource == discovery.IdentitySourceIPP
	if !ippIdentity && time.Now().Before(d.ippRetryAfter) {
		return printeripp.Snapshot{}, errIPPBackoff
	}
	snapshot, err := a.queryIPP(ctx, d, a.ippTargetStatusFn)
	if !ippIdentity && (errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, wsaeConnRefused)) {
		host, target := d.host, d.ippTarget
		retryAfter := time.Now().Add(ippRefusedBackoff)
		d.update(func(d *device) {
			if d.host == host && d.ippTarget == target {
				d.ippRetryAfter = retryAfter
			}
		})
	}
	return snapshot, err
}

func (a *Agent) queryIPP(
	ctx context.Context,
	d *device,
	targetCollector printeripp.TargetQueryFunc,
) (printeripp.Snapshot, error) {
	if a.cfg != nil && !a.cfg.IPPEnabled() {
		return printeripp.Snapshot{}, errors.New("IPP collector is disabled by configuration")
	}
	var snapshot printeripp.Snapshot
	var err error
	switch {
	case a.ippQueryFn != nil:
		snapshot, err = a.ippQueryFn(ctx, d.host, d.serial)
	case targetCollector != nil:
		snapshot, err = targetCollector(ctx, d.effectiveIPPTarget(), d.serial)
	default:
		return printeripp.Snapshot{}, errors.New("IPP collector is disabled")
	}
	if err == nil {
		d.update(func(d *device) { d.ippRetryAfter = time.Time{} })
	}
	return a.validateIPPSnapshot(d, snapshot, err)
}

// ADR-0080
func (a *Agent) validateIPPSnapshot(
	d *device,
	snapshot printeripp.Snapshot,
	err error,
) (printeripp.Snapshot, error) {
	if err != nil {
		return printeripp.Snapshot{}, err
	}
	if snapshot.Serial != d.serial {
		return printeripp.Snapshot{}, fmt.Errorf("IPP identity mismatch: expected %q, got %q", d.serial, snapshot.Serial)
	}
	return snapshot, nil
}

type devicePoll struct {
	dev                *device
	ctx                context.Context
	plan               collectorPlan
	startedAt          time.Time
	sess               snmp.Session
	snmpErr            error
	snmpIdentityProven bool
	ippIdentityProven  bool
	release            func()
}

// ADR-0080
func (a *Agent) openDevicePoll(ctx context.Context, registered *device) (devicePoll, bool) {
	registered.ioMu.Lock()
	d := registered.pollCopy()
	ctx, cancel, err := a.beginDeviceWork(ctx, d)
	if err != nil {
		registered.ioMu.Unlock()
		return devicePoll{}, false
	}
	p := devicePoll{dev: d, ctx: ctx, plan: a.collectorPlanFor(d), startedAt: time.Now().UTC(), snmpErr: errSNMPUnavailable}
	release := func() {
		if p.sess != nil {
			_ = p.sess.Close()
		}
		cancel()
		registered.ioMu.Unlock()
	}
	p.ippIdentityProven, err = a.initialIPPIdentity(ctx, d)
	if err != nil {
		release()
		return devicePoll{}, false
	}
	if d.canPollSNMP() {
		sess, err := a.dial(ctx, d)
		p.snmpErr = err
		if err == nil {
			p.sess = sess
			if d.identitySource != discovery.IdentitySourceIPP && !a.verifyIdentity(sess, d, p.plan) {
				release()
				return devicePoll{}, false
			}
			p.snmpIdentityProven = true
		}
	}
	p.release = release
	return p, true
}
