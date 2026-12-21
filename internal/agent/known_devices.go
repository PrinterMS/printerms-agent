package agent

import (
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/knownprinters"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0079
func (a *Agent) restoreKnownDevices() {
	if a.knownPrinters == nil || a.cfg == nil || a.currentRole() == roleStandby || a.cfg.SNMPV3Missing() {
		return
	}
	hints, err := a.knownPrinters.Load()
	if err != nil && a.log != nil {
		a.log.Warn("known-printer state was partially or wholly rejected", slog.String("error", err.Error()))
	}
	now := time.Now().UTC()
	scope := a.effectiveCIDRs()
	candidates := make([]*device, 0, len(hints))
	for _, hint := range hints {
		localConnector := hint.IPPTarget.Transport == printeripp.TransportIPPUSB
		if now.Sub(hint.LastSeenAt) > knownPrinterRetention ||
			(localConnector && (!a.effectiveIPPUSBEnabled() || a.cfg.Discovery.Scanless)) ||
			(!localConnector && (!hostWithinDiscoveryScope(hint.Host, scope, a.cfg.Discovery.Scanless) ||
				!a.inEffectiveScope(hint.Host))) {
			continue
		}
		device, ok := a.deviceFromKnownHint(hint, now)
		if !ok {
			continue
		}
		candidates = append(candidates, device)
	}
	restored := 0
	a.mu.Lock()
	if a.devices == nil {
		a.devices = make(map[string]*device)
	}
	for _, device := range candidates {
		key := deviceKey(device.manufacturer, device.serial)
		if _, exists := a.devices[key]; exists {
			continue
		}
		a.devices[key] = device
		restored++
	}
	a.mu.Unlock()
	if restored > 0 && a.log != nil {
		a.log.Info("restored serial-gated known printers", slog.Int("printers", restored))
	}
}

// ADR-0073
func (a *Agent) pruneOutOfScopeDevices() {
	removed := 0
	a.mu.Lock()
	scope := a.effectiveScope.Load()
	for key, d := range a.devices {
		d.stateMu.Lock()
		host, localConnector := d.host, d.effectiveIPPTarget().IsIPPUSB()
		d.stateMu.Unlock()
		if localConnector || hostInScope(scope, host) {
			continue
		}
		delete(a.devices, key)
		removed++
	}
	a.mu.Unlock()
	a.outOfScopeDevices.Store(int64(removed))
	if removed == 0 {
		return
	}
	if a.log != nil {
		a.log.Warn("removed known printers outside the effective scan scope", slog.Int("printers", removed))
	}
	a.persistKnownDevices()
}

// ADR-0079
func (a *Agent) deviceFromKnownHint(hint knownprinters.Hint, now time.Time) (*device, bool) {
	if hint.IdentitySource == discovery.IdentitySourceIPP && !a.cfg.IPPEnabled() {
		return nil, false
	}
	snmpAvailable := hint.SNMPAvailable
	community := ""
	if snmpAvailable {
		switch hint.SNMPVersion {
		case snmp.V1, snmp.V2c:
			if !a.cfg.SNMPMinVersion().Permits(hint.SNMPVersion) ||
				hint.CommunityIndex < 0 || hint.CommunityIndex >= len(a.cfg.SNMP.Communities) {
				snmpAvailable = false
			} else {
				community = a.cfg.SNMP.Communities[hint.CommunityIndex]
			}
		case snmp.V3:
			if a.cfg.SNMP.V3 == nil || strings.TrimSpace(a.cfg.SNMP.V3.Username) == "" {
				snmpAvailable = false
			}
		default:
			snmpAvailable = false
		}
	}
	if hint.IdentitySource == discovery.IdentitySourceSNMP && !snmpAvailable {
		return nil, false
	}

	target := printeripp.Target{}
	if a.cfg.IPPEnabled() && hint.IPPTarget.Host != "" {
		var validated printeripp.Target
		var err error
		if hint.IPPTarget.Transport == printeripp.TransportIPPUSB {
			validated, err = printeripp.NewIPPUSBTarget(
				hint.IPPTarget.Host, int(hint.IPPTarget.Port), hint.IPPTarget.ResourcePath,
				hint.IPPTarget.ConnectorSerial, hint.IPPTarget.ConnectorHWID,
			)
		} else {
			validated, err = printeripp.NewTarget(
				hint.IPPTarget.Host, hint.IPPTarget.ResourcePath,
				hint.IPPTarget.ServerName, hint.IPPTarget.Secure,
			)
		}
		if err != nil || validated.Host != hint.Host {
			return nil, false
		}
		target = validated
	}
	if hint.IdentitySource == discovery.IdentitySourceIPP && target.IsZero() {
		return nil, false
	}

	device := &device{
		serial: hint.Serial, manufacturer: hint.Manufacturer, model: hint.Model,
		host: hint.Host, version: hint.SNMPVersion, community: community,
		snmpAvailable: snmpAvailable, identitySource: hint.IdentitySource, ippTarget: target,
		sysObjectID: hint.SysObjectID, sysDescr: hint.SysDescr, firmware: hint.Firmware,
		lastSeenAt: hint.LastSeenAt, lastCounterAt: hint.LastCounterAt, lastSupplyAt: hint.LastSupplyAt,
		counterCatchupPending: hint.CounterPending || a.restoredTierIsDue(tierCounters, hint.LastCounterAt, now),
		supplyCatchupPending:  hint.SupplyPending || a.restoredTierIsDue(tierSupplies, hint.LastSupplyAt, now),
	}
	device.primed = !device.lastCounterAt.IsZero() || !device.lastSupplyAt.IsZero()
	device.restoreLastTotal(a.baselines, device.manufacturer)
	return device, true
}

func (a *Agent) restoredTierIsDue(tier string, lastSuccess, now time.Time) bool {
	if lastSuccess.IsZero() {
		return true
	}
	next := a.tierNextRun(tier, true)(lastSuccess)
	return !next.After(now)
}

// ADR-0079
func (a *Agent) pendingCatchupDevices() []*device {
	devices := a.snapshotDevices()
	pending := make([]*device, 0, len(devices))
	for _, device := range devices {
		device.stateMu.Lock()
		due := device.counterCatchupPending || device.supplyCatchupPending
		device.stateMu.Unlock()
		if due {
			pending = append(pending, device)
		}
	}
	return pending
}

func hostWithinDiscoveryScope(host string, scope []string, scanless bool) bool {
	address, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	address = address.WithZone("").Unmap()
	for _, configured := range scope {
		value := strings.TrimSpace(configured)
		if exact, exactErr := netip.ParseAddr(value); exactErr == nil {
			if exact.WithZone("").Unmap() == address {
				return true
			}
			continue
		}
		if scanless {
			continue
		}
		prefix, prefixErr := netip.ParsePrefix(value)
		if prefixErr != nil {
			continue
		}
		prefix = prefix.Masked()
		if prefix.Addr().BitLen() == address.BitLen() && prefix.Contains(address) {
			return true
		}
	}
	return false
}

// ADR-0079
func (a *Agent) persistKnownDevices() bool {
	a.knownStateMu.Lock()
	defer a.knownStateMu.Unlock()
	return a.persistKnownDeviceSnapshotLocked(false)
}

// ADR-0079
func (a *Agent) persistKnownDevicesAllowEmpty() {
	a.knownStateMu.Lock()
	defer a.knownStateMu.Unlock()
	a.persistKnownDeviceSnapshotLocked(true)
}

func (a *Agent) persistKnownDevicesIfDue(now time.Time) {
	a.knownStateMu.Lock()
	defer a.knownStateMu.Unlock()
	if !a.knownStateLastSaved.IsZero() {
		elapsed := now.Sub(a.knownStateLastSaved)
		if elapsed >= 0 && elapsed < knownPrinterStateRefresh {
			return
		}
	}
	a.persistKnownDeviceSnapshotLocked(false)
}

// ADR-0079
func (a *Agent) persistKnownDeviceSnapshotLocked(allowEmpty bool) bool {
	if a.knownPrinters == nil || a.cfg == nil {
		return false
	}
	devices := a.snapshotDevices()
	if len(devices) == 0 && !allowEmpty {
		return false
	}
	hints := make([]knownprinters.Hint, 0, len(devices))
	skipped := 0
	for _, device := range devices {
		device.stateMu.Lock()
		hint, ok := a.knownHintFromDevice(device)
		device.stateMu.Unlock()
		if ok {
			hints = append(hints, hint)
		} else {
			skipped++
		}
	}
	if skipped > 0 && a.log != nil {
		a.log.Debug("known-printer state skipped unhintable devices", slog.Int("skipped", skipped))
	}
	err := a.knownPrinters.Save(hints)
	var warning *knownprinters.SaveWarning
	if err == nil || errors.As(err, &warning) {
		a.knownStateLastSaved = time.Now().UTC()
	}
	if err != nil && a.log != nil {
		a.log.Warn("known-printer state persistence was incomplete", slog.String("error", err.Error()))
	}
	complete := warning == nil || warning.Omitted() == 0
	return (err == nil || warning != nil) && complete
}

func (a *Agent) knownHintFromDevice(device *device) (knownprinters.Hint, bool) {
	if device.serial == "" || device.host == "" || device.lastSeenAt.IsZero() {
		return knownprinters.Hint{}, false
	}
	identitySource := device.identitySource
	if identitySource == "" {
		identitySource = discovery.IdentitySourceSNMP
	}
	communityIndex := -1
	if device.snmpAvailable || identitySource == discovery.IdentitySourceSNMP {
		switch device.version {
		case snmp.V1, snmp.V2c:
			communityIndex = slices.Index(a.cfg.SNMP.Communities, device.community)
			if communityIndex < 0 {
				return knownprinters.Hint{}, false
			}
		case snmp.V3:
		default:
			return knownprinters.Hint{}, false
		}
	}
	target := device.effectiveIPPTarget()
	if !a.cfg.IPPEnabled() {
		target = printeripp.Target{}
	}
	if identitySource == discovery.IdentitySourceIPP && target.IsZero() {
		return knownprinters.Hint{}, false
	}
	return knownprinters.Hint{
		Serial: device.serial, Manufacturer: device.manufacturer, Model: device.model,
		Host: device.host, SNMPAvailable: device.snmpAvailable, SNMPVersion: device.version,
		CommunityIndex: communityIndex, IdentitySource: identitySource,
		IPPTarget: knownprinters.Target{
			Host: target.Host, ResourcePath: target.ResourcePath, ServerName: target.ServerName,
			Secure: target.Secure, Port: target.Port, Transport: target.Transport,
			ConnectorSerial: target.ConnectorSerial, ConnectorHWID: target.ConnectorHWID,
		},
		SysObjectID: device.sysObjectID, SysDescr: device.sysDescr, Firmware: device.firmware,
		LastSeenAt: device.lastSeenAt, LastCounterAt: device.lastCounterAt, LastSupplyAt: device.lastSupplyAt,
		CounterPending: device.counterCatchupPending, SupplyPending: device.supplyCatchupPending,
	}, true
}
