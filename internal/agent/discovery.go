package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/worklease"
)

func (a *Agent) runDiscovery(ctx context.Context) {
	a.attemptDiscovery(ctx)
	a.publishStatus()
}

func deviceAtHostWithSerialLocked(devices map[string]*device, host, serial string) (string, *device) {
	for key, candidate := range devices {
		candidate.stateMu.Lock()
		matches := candidate.host == host && candidate.serial == serial
		candidate.stateMu.Unlock()
		if matches {
			return key, candidate
		}
	}
	return "", nil
}

func ambiguousDiscoverySerials(found []discovery.Identity) map[string]bool {
	type owner struct {
		host, manufacturer string
	}
	owners := make(map[string]owner, len(found))
	ambiguous := map[string]bool{}
	for i := range found {
		id := &found[i]
		if id.Serial == "" {
			continue
		}
		current := owner{host: id.Host, manufacturer: id.Manufacturer}
		if previous, ok := owners[id.Serial]; ok && previous != current {
			ambiguous[id.Serial] = true
			continue
		}
		owners[id.Serial] = current
	}
	return ambiguous
}

func mergeDiscoveryIdentities(found []discovery.Identity) []discovery.Identity {
	merged := make(map[string]discovery.Identity, len(found))
	order := make([]string, 0, len(found))
	for _, candidate := range found {
		key := candidate.Host + "\x00" + candidate.Serial
		current, exists := merged[key]
		if !exists {
			merged[key] = candidate
			order = append(order, key)
			continue
		}
		preferredTarget := current.IPPTarget
		if ippTargetRank(candidate.IPPTarget) > ippTargetRank(current.IPPTarget) {
			preferredTarget = candidate.IPPTarget
		}
		if !current.SNMPAvailable && candidate.SNMPAvailable {
			current = candidate
		} else {
			if current.Manufacturer == "" {
				current.Manufacturer = candidate.Manufacturer
			}
			if current.Model == "" {
				current.Model = candidate.Model
			}
		}
		current.IPPTarget = preferredTarget
		merged[key] = current
	}
	result := make([]discovery.Identity, 0, len(order))
	for _, key := range order {
		result = append(result, merged[key])
	}
	return result
}

func ippTargetRank(target printeripp.Target) int {
	rank := 0
	if target.ResourcePath != "" {
		rank += 1
	}
	if target.Secure {
		rank += 2
	}
	return rank
}

// ADR-0586
func (a *Agent) effectiveCIDRs() []string {
	if scope := a.effectiveScope.Load(); scope != nil {
		return slices.Clone(scope.cidrs)
	}
	if fallback := a.configuredFallback(); len(fallback) > 0 {
		return fallback
	}
	return localCIDRs()
}

func (a *Agent) discoverIPPTargets(ctx context.Context, scope []string) []printeripp.Target {
	if a.cfg == nil || !a.cfg.MDNSEnabled() || a.cfg.Discovery.Scanless || a.ippTargetBrowser == nil {
		return nil
	}
	targets, err := a.ippTargetBrowser.Browse(ctx, scope, a.cfg.Discovery.MaxHosts)
	if err != nil && ctx.Err() == nil {
		a.log.Warn("DNS-SD printer discovery was incomplete", slog.String("error", err.Error()))
	}
	var inScope []printeripp.Target
	for _, target := range targets {
		if a.targetInEffectiveScope(target) {
			inScope = append(inScope, target)
		}
	}
	return inScope
}

func (a *Agent) discoverWSDAddresses(ctx context.Context, scope []string) []string {
	if a.cfg == nil || !a.effectiveWSDEnabled() || a.cfg.Discovery.Scanless || a.wsdAddressBrowser == nil {
		return nil
	}
	addresses, err := a.wsdAddressBrowser.Browse(ctx, scope, a.cfg.Discovery.MaxHosts)
	if err != nil && ctx.Err() == nil {
		a.log.Warn("WS-Discovery printer discovery was incomplete", slog.String("error", err.Error()))
	}
	var inScope []string
	for _, host := range addresses {
		if a.inEffectiveScope(host) {
			inScope = append(inScope, host)
		}
	}
	return inScope
}

func (a *Agent) discoverIPPUSBTargets(ctx context.Context) []printeripp.Target {
	if a.cfg == nil || !a.effectiveIPPUSBEnabled() || a.cfg.Discovery.Scanless || a.ippUSBTargetBrowser == nil {
		return nil
	}
	targets, err := a.ippUSBTargetBrowser.Browse(ctx, nil, a.cfg.Discovery.MaxHosts)
	if err != nil && ctx.Err() == nil {
		a.log.Warn("IPP-over-USB connector discovery was incomplete", slog.String("error", err.Error()))
	}
	return targets
}

func (a *Agent) effectiveWSDEnabled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.remoteWSDEnabled != nil {
		return *a.remoteWSDEnabled
	}
	return a.cfg != nil && a.cfg.WSDEnabled()
}

func (a *Agent) effectiveIPPUSBEnabled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.remoteIPPUSBEnabled != nil {
		return *a.remoteIPPUSBEnabled && a.cfg != nil && a.cfg.IPPEnabled()
	}
	return a.cfg != nil && a.cfg.IPPUSBEnabled()
}

// ADR-0586
func mergeDiscoveryHosts(candidates, swept []string, limit int) []string {
	if limit <= 0 {
		limit = len(candidates) + len(swept)
	}
	result := make([]string, 0, min(limit, len(candidates)+len(swept)))
	seen := make(map[string]struct{}, len(candidates)+len(swept))
	for _, group := range [][]string{candidates, swept} {
		for _, host := range group {
			if len(result) >= limit {
				return result
			}
			if _, exists := seen[host]; exists {
				continue
			}
			seen[host] = struct{}{}
			result = append(result, host)
		}
	}
	return result
}

// ADR-0586
func (a *Agent) primeDevices(ctx context.Context, devs []*device) {
	if len(devs) == 0 {
		return
	}
	defer func() {
		for _, d := range devs {
			d.update(func(d *device) { d.priming = false })
		}
	}()
	a.log.Info("priming newly discovered devices", slog.Int("count", len(devs)))
	answered := make(map[string]bool, len(devs))
	collectCounters := a.collectionEnabled(tierCounters)
	collectSupplies := a.collectionEnabled(tierSupplies)
	collectErrors := a.collectionEnabled(tierStatus)
	if collectCounters {
		for _, key := range a.pollCountersFor(ctx, devs, true) {
			answered[key] = true
		}
	}
	if collectSupplies {
		for _, key := range a.pollSuppliesFor(ctx, devs, true) {
			answered[key] = true
		}
	}
	if collectErrors {
		a.pollStatusFor(ctx, devs, true)
	}
	if collectErrors && !collectCounters && !collectSupplies {
		for _, device := range devs {
			answered[device.key()] = true
		}
	}
	if len(answered) == 0 {
		return
	}
	for _, d := range devs {
		d.stateMu.Lock()
		if answered[deviceKey(d.manufacturer, d.serial)] {
			d.primed = true
		}
		d.stateMu.Unlock()
	}
}

const (
	initialHeartbeatAttempts       = 3
	initialHeartbeatAttemptTimeout = 20 * time.Second
	initialHeartbeatRetryDelay     = 2 * time.Second
)

// ADR-0586
func localCIDRs() []string {
	ifaces, err := discovery.PhysicalLANInterfaces()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if cidr, ok := lanScanRange(ipnet); ok && !seen[cidr] {
				seen[cidr] = true
				out = append(out, cidr)
			}
		}
	}
	return out
}

func lanScanRange(ipnet *net.IPNet) (string, bool) {
	if ip4 := ipnet.IP.To4(); ip4 != nil {
		if !ip4.IsPrivate() {
			return "", false
		}
		return fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2]), true
	}
	address, valid := netip.AddrFromSlice(ipnet.IP)
	ones, bits := ipnet.Mask.Size()
	if !valid || bits != 128 || ones < 0 {
		return "", false
	}
	address = address.Unmap()
	if !address.Is6() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
		return "", false
	}
	return netip.PrefixFrom(address, ones).Masked().String(), true
}

// ADR-0586
func (a *Agent) attemptDiscovery(ctx context.Context) (completed bool) {
	if !a.sweeping.CompareAndSwap(false, true) {
		a.discoveryRestart.Store(true)
		return false
	}
	defer func() {
		a.sweeping.Store(false)
		if a.discoveryRestart.Swap(false) && ctx.Err() == nil {
			go a.runDiscovery(ctx)
		}
	}()
	if !a.remoteConfigSeen.Load() {
		a.refreshRemoteConfig(ctx)
	}
	if a.currentRole() == roleStandby {
		return false
	}
	scope := slices.Clone(a.refreshEffectiveScope().cidrs)
	window := a.planDiscoveryWindow(scope)
	a.startDiscoveryObservation(window)
	defer func() { a.finishDiscoveryObservation(window, completed) }()
	permissionLost := a.authorizeDiscoveryWork(window)
	candidates := a.discoveryCandidates(ctx, scope, window)
	hosts, ippTargets := candidates.hosts, candidates.ippTargets
	if len(hosts) == 0 && len(ippTargets) == 0 {
		if ctx.Err() == nil && a.discoveryWindowStillOwned(window) {
			a.completeDiscoveryWindow(window)
			return true
		}
		return false
	}
	probedHosts := make(map[string]bool, len(hosts)+len(ippTargets))
	for _, host := range hosts {
		probedHosts[host] = true
	}
	for _, target := range ippTargets {
		probedHosts[target.Host] = true
	}
	found := a.prober.Sweep(ctx, hosts, a.cfg.Discovery.Concurrency, time.Duration(a.cfg.Discovery.ProbeDelayMs)*time.Millisecond)
	found = append(found, a.prober.SweepTargets(
		ctx, ippTargets, a.cfg.Discovery.Concurrency,
		time.Duration(a.cfg.Discovery.ProbeDelayMs)*time.Millisecond,
	)...)
	if ctx.Err() != nil || permissionLost.Load() || !a.discoveryWindowStillOwned(window) {
		return false
	}
	found = mergeDiscoveryIdentities(found)
	ambiguousSerials := ambiguousDiscoverySerials(found)
	for serial := range ambiguousSerials {
		a.log.Error("duplicate printer serial discovered at multiple identities; refusing attribution",
			slog.String("serial", serial))
	}

	toPrime, deviceCount, registryChanged := a.mergeDiscovered(found, ambiguousSerials, probedHosts)
	if registryChanged {
		a.persistKnownDevicesAllowEmpty()
	}
	a.completeDiscoveryWindow(window)

	a.log.Info("discovery complete", slog.Int("swept", len(hosts)),
		slog.Int("wsdCandidates", len(candidates.wsdHosts)), slog.Int("mdnsCandidates", len(candidates.mdnsTargets)),
		slog.Int("ippUSBCandidates", len(candidates.ippUSBTargets)),
		slog.Int("printers", deviceCount))

	if len(toPrime) > 0 {
		a.primeWG.Add(1)
		go func() {
			defer a.primeWG.Done()
			a.primeDevices(ctx, toPrime)
		}()
	}
	return ctx.Err() == nil && a.discoveryWindowStillOwned(window)
}

func (a *Agent) authorizeDiscoveryWork(window discoveryWindow) *atomic.Bool {
	permissionLost := &atomic.Bool{}
	a.prober.SetWorkAuthorization(func(parent context.Context, target printeripp.Target) (context.Context, context.CancelFunc, error) {
		work := a.workGate.Snapshot(time.Now())
		if work.Generation != window.workGeneration || a.workScopeRevision() != window.scopeRevision {
			permissionLost.Store(true)
			return nil, nil, worklease.ErrNoLease
		}
		bounded, cancel, err := a.beginTargetWork(parent, target)
		if err != nil {
			permissionLost.Store(true)
			return bounded, cancel, err
		}
		return bounded, func() {
			deadline, hasDeadline := bounded.Deadline()
			if bounded.Err() != nil || (hasDeadline && !time.Now().Before(deadline)) {
				permissionLost.Store(true)
			}
			cancel()
		}, nil
	})
	return permissionLost
}

type discoverySweepCandidates struct {
	hosts, wsdHosts                        []string
	mdnsTargets, ippUSBTargets, ippTargets []printeripp.Target
}

// ADR-0586
func (a *Agent) discoveryCandidates(ctx context.Context, scope []string, window discoveryWindow) discoverySweepCandidates {
	var c discoverySweepCandidates
	if !a.cfg.SNMPV3Missing() {
		c.wsdHosts = a.discoverWSDAddresses(ctx, scope)
		c.hosts = mergeDiscoveryHosts(window.hosts, c.wsdHosts, a.cfg.Discovery.MaxHosts)
		c.mdnsTargets = a.discoverIPPTargets(ctx, scope)
		c.ippUSBTargets = a.discoverIPPUSBTargets(ctx)
		c.ippTargets = append(append([]printeripp.Target(nil), c.mdnsTargets...), c.ippUSBTargets...)
	}
	c.hosts = slices.DeleteFunc(c.hosts, func(host string) bool { return !a.ownsTarget(printeripp.Target{Host: host}) })
	c.ippTargets = slices.DeleteFunc(c.ippTargets, func(target printeripp.Target) bool { return !a.ownsTarget(target) })
	return c
}

// ADR-0586
func (a *Agent) mergeDiscovered(found []discovery.Identity, ambiguousSerials, probedHosts map[string]bool) (toPrime []*device, deviceCount int, registryChanged bool) {
	seen := make(map[string]bool, len(found))
	discoveredAt := time.Now().UTC()

	a.mu.Lock()
	for key, d := range a.devices {
		d.stateMu.Lock()
		ambiguous := ambiguousSerials[d.serial]
		d.stateMu.Unlock()
		if ambiguous {
			delete(a.devices, key)
			registryChanged = true
		}
	}
	unidentifiedFound := map[string]bool{}
	identifiedHosts := map[string]bool{}
	for _, id := range found {
		if id.Serial == "" {
			a.log.Warn("discovered printer has no stable serial after vendor fallbacks; keeping it as unidentified",
				slog.String("host", id.Host), slog.String("manufacturer", id.Manufacturer),
				slog.String("sysObjectID", id.SysObjectID))
			a.recordUnidentifiedLocked(id, discoveredAt)
			unidentifiedFound[id.Host] = true
			continue
		}
		identifiedHosts[id.Host] = true
		if ambiguousSerials[id.Serial] {
			continue
		}
		key := deviceKey(id.Manufacturer, id.Serial)
		seen[key] = true
		d, changed := a.registeredDeviceLocked(key, id)
		if changed {
			registryChanged = true
		}
		changed, prime := refreshDiscoveredDevice(d, id, discoveredAt)
		if changed {
			registryChanged = true
		}
		if prime {
			toPrime = append(toPrime, d)
		}
	}
	a.pruneUnidentifiedLocked(unidentifiedFound, identifiedHosts, probedHosts, discoveredAt)
	if a.ageOutDevicesLocked(seen, probedHosts, discoveredAt) {
		registryChanged = true
	}
	deviceCount = len(a.devices)
	a.mu.Unlock()
	return toPrime, deviceCount, registryChanged
}

// ADR-0586
func (a *Agent) registeredDeviceLocked(key string, id discovery.Identity) (d *device, changed bool) {
	d, ok := a.devices[key]
	if !ok {
		if previousKey, existing := deviceAtHostWithSerialLocked(a.devices, id.Host, id.Serial); existing != nil {
			delete(a.devices, previousKey)
			a.devices[key] = existing
			d, ok = existing, true
			changed = true
		}
	}
	if !ok {
		d = &device{serial: id.Serial}
		changed = true
		d.restoreLastTotal(a.baselines, id.Manufacturer)
		a.devices[key] = d
	}
	return d, changed
}

// ADR-0586
func refreshDiscoveredDevice(d *device, id discovery.Identity, discoveredAt time.Time) (changed, prime bool) {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	firmware := id.Firmware
	if firmware == "" {
		firmware = d.firmware
	}
	if d.host != id.Host || d.version != id.Version || d.community != id.Community ||
		d.snmpAvailable != id.SNMPAvailable || d.identitySource != id.IdentitySource ||
		d.ippTarget != id.IPPTarget || d.manufacturer != id.Manufacturer || d.model != id.Model ||
		d.sysObjectID != id.SysObjectID || d.sysDescr != id.SysDescr || d.firmware != firmware {
		changed = true
	}
	if d.host != id.Host || d.ippTarget != id.IPPTarget {
		d.ippRetryAfter = time.Time{}
	}
	d.lastSeenAt = discoveredAt
	d.host, d.version, d.community = id.Host, id.Version, id.Community
	d.snmpAvailable, d.identitySource = id.SNMPAvailable, id.IdentitySource
	d.ippTarget = id.IPPTarget
	d.manufacturer, d.model = id.Manufacturer, id.Model
	d.sysObjectID, d.sysDescr = id.SysObjectID, id.SysDescr
	d.firmware = firmware
	if !d.primed && !d.priming {
		d.priming = true
		prime = true
	}
	return changed, prime
}

// ADR-0586
func (a *Agent) ageOutDevicesLocked(seen, probedHosts map[string]bool, discoveredAt time.Time) (evicted bool) {
	for key, d := range a.devices {
		if seen[key] {
			continue
		}
		d.stateMu.Lock()
		if !probedHosts[d.host] {
			d.stateMu.Unlock()
			continue
		}
		evict := discoveredAt.Sub(d.lastSeenAt) > knownPrinterRetention
		serial := d.serial
		d.stateMu.Unlock()
		if evict {
			delete(a.devices, key)
			evicted = true
			a.log.Info("evicting device absent from discovery", slog.String("serial", serial))
		}
	}
	return evicted
}
