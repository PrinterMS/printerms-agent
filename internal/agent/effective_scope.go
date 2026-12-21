package agent

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/config"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/worklease"
)

var errOutsideEffectiveScope = fmt.Errorf("%w: target outside effective scan scope", worklease.ErrNoLease)

// ADR-0073
type effectiveScope struct {
	remote   []string
	fallback []string
	cidrs    []string
	prefixes []netip.Prefix
	addrs    []netip.Addr
	scanless bool
	policy   string
}

// ADR-0073
func buildEffectiveScope(remote, fallback []string, scanless bool, policy string) *effectiveScope {
	scope := &effectiveScope{
		remote:   slices.Clone(remote),
		fallback: slices.Clone(fallback),
		scanless: scanless,
		policy:   policy,
	}
	if len(scope.remote) > 0 {
		scope.cidrs = slices.Clone(scope.remote)
	} else {
		scope.cidrs = slices.Clone(scope.fallback)
	}
	for _, raw := range scope.cidrs {
		value := strings.TrimSpace(raw)
		if address, err := netip.ParseAddr(value); err == nil {
			scope.addrs = append(scope.addrs, address.WithZone("").Unmap())
			continue
		}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			scope.prefixes = append(scope.prefixes, config.UnmapScanPrefix(prefix).Masked())
		}
	}
	return scope
}

func (s *effectiveScope) contains(host string) bool {
	address, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	address = address.WithZone("").Unmap()
	if slices.Contains(s.addrs, address) {
		return true
	}
	if s.scanless {
		return false
	}
	for _, prefix := range s.prefixes {
		if prefix.Addr().BitLen() == address.BitLen() && prefix.Contains(address) {
			return true
		}
	}
	return false
}

// ADR-0073
func hostInScope(scope *effectiveScope, host string) bool {
	address, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	if config.DeniedHost(address.WithZone("").Unmap()) {
		return false
	}
	return scope == nil || scope.contains(host)
}

func (a *Agent) inEffectiveScope(host string) bool {
	return hostInScope(a.effectiveScope.Load(), host)
}

func (a *Agent) targetInEffectiveScope(target printeripp.Target) bool {
	return target.IsIPPUSB() || a.inEffectiveScope(target.Host)
}

func (a *Agent) scopeSettings() (scanless bool, policy string) {
	policy = config.ScanRangePolicyOpen
	if a.cfg == nil {
		return false, policy
	}
	if configured := a.cfg.RemoteConfig.ScanRanges; configured != "" {
		policy = configured
	}
	return a.cfg.Discovery.Scanless, policy
}

func (a *Agent) configuredFallback() []string {
	if a.cfg == nil {
		return nil
	}
	return a.cfg.CIDRs
}

func (a *Agent) initialEffectiveScope() *effectiveScope {
	fallback := a.configuredFallback()
	if len(fallback) == 0 {
		fallback = localCIDRs()
	}
	scanless, policy := a.scopeSettings()
	return buildEffectiveScope(nil, fallback, scanless, policy)
}

// ADR-0073
func (a *Agent) storeEffectiveScopeLocked() {
	var fallback []string
	if previous := a.effectiveScope.Load(); previous != nil {
		fallback = previous.fallback
	} else {
		fallback = a.configuredFallback()
	}
	scanless, policy := a.scopeSettings()
	a.effectiveScope.Store(buildEffectiveScope(a.remoteCIDRs, fallback, scanless, policy))
}

// ADR-0073
func (a *Agent) refreshEffectiveScope() *effectiveScope {
	fallback := slices.Clone(a.configuredFallback())
	if len(fallback) == 0 {
		fallback = localCIDRs()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	scanless, policy := a.scopeSettings()
	scope := buildEffectiveScope(a.remoteCIDRs, fallback, scanless, policy)
	a.effectiveScope.Store(scope)
	return scope
}
