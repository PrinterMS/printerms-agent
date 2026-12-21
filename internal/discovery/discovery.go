package discovery

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/config"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/normalize"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/vendor"
)

var ErrNoPrinter = errors.New("no printer identity at host")

const (
	IdentitySourceSNMP = "snmp"
	IdentitySourceIPP  = "ipp"
)

func Hosts(cidr string) ([]string, error) {
	if ip := net.ParseIP(cidr); ip != nil {
		return []string{ip.String()}, nil
	}
	parsed, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("parse CIDR %q: %w", cidr, err)
	}
	prefix := config.UnmapScanPrefix(parsed).Masked()
	bits := prefix.Addr().BitLen()
	if bits-prefix.Bits() > 16 {
		return nil, fmt.Errorf("CIDR %q is too large (> /%d hosts)", cidr, bits-16)
	}

	var hosts []string
	for addr := prefix.Addr(); addr.IsValid() && prefix.Contains(addr); addr = addr.Next() {
		hosts = append(hosts, addr.String())
	}
	if bits == 32 && bits-prefix.Bits() >= 2 {
		hosts = hosts[1 : len(hosts)-1]
	}
	return hosts, nil
}

type Identity struct {
	Host           string
	SysObjectID    string
	SysDescr       string
	Firmware       string
	Model          string
	Manufacturer   string
	Serial         string
	Version        snmp.Version
	Community      string
	SNMPAvailable  bool
	IdentitySource string
	IPPTarget      printeripp.Target
}

type Dialer func(cfg snmp.Config) (snmp.Session, error)

func ProductionDialer(cfg snmp.Config) (snmp.Session, error) { return AuditDialer(true)(cfg) }

// ADR-0645
func AuditDialer(enterpriseSubtree bool) Dialer {
	return func(cfg snmp.Config) (snmp.Session, error) {
		guard, err := boundary.DialSNMP(boundary.SNMPDial{Config: cfg, Guard: boundary.Options{Mode: boundary.Audit, EnterpriseSubtree: enterpriseSubtree}})
		if err != nil {
			return nil, err
		}
		return guard, nil
	}
}

// ADR-0101
type Prober struct {
	authorize         func(context.Context, printeripp.Target) (context.Context, context.CancelFunc, error)
	dial              Dialer
	communities       []string
	v3                *snmp.V3Credentials
	minVersion        snmp.Version
	timeout           time.Duration
	retries           int
	definitions       modelDefinitionResolver
	ippTargetDiscover printeripp.TargetDiscoverFunc
}

func (p *Prober) SetWorkAuthorization(authorize func(context.Context, printeripp.Target) (context.Context, context.CancelFunc, error)) {
	p.authorize = authorize
}

type modelDefinitionResolver interface {
	Resolve(modeldefs.Identity) (modeldefs.Selection, bool, error)
}

func (p *Prober) SetModelDefinitions(definitions modelDefinitionResolver) {
	p.definitions = definitions
}

func (p *Prober) SetIPPTargetDiscovery(discover printeripp.TargetDiscoverFunc) {
	p.ippTargetDiscover = discover
}

func NewProber(dial Dialer, communities []string, v3 *snmp.V3Credentials, timeout time.Duration, retries int) *Prober {
	if dial == nil {
		dial = ProductionDialer
	}
	if len(communities) == 0 {
		communities = []string{config.DefaultCommunity}
	}
	return &Prober{dial: dial, communities: communities, v3: v3, timeout: timeout, retries: retries}
}

func (p *Prober) SetMinVersion(version snmp.Version) {
	p.minVersion = version
}

// ADR-0101
func (p *Prober) candidates(host string) []snmp.Config {
	var out []snmp.Config
	if p.v3 != nil && p.v3.Username != "" {
		out = append(out, snmp.Config{Host: host, Version: snmp.V3, V3: p.v3, Timeout: p.timeout, Retries: p.retries})
	}
	if p.minVersion.Permits(snmp.V2c) {
		for _, c := range p.communities {
			out = append(out, snmp.Config{Host: host, Version: snmp.V2c, Community: c, Timeout: p.timeout, Retries: p.retries})
		}
	}
	if p.minVersion.Permits(snmp.V1) {
		for _, c := range p.communities {
			out = append(out, snmp.Config{Host: host, Version: snmp.V1, Community: c, Timeout: p.timeout, Retries: p.retries})
		}
	}
	return out
}

func (p *Prober) Probe(ctx context.Context, host string) (*Identity, error) {
	return p.ProbeTarget(ctx, printeripp.Target{Host: host})
}

func (p *Prober) ProbeTarget(ctx context.Context, target printeripp.Target) (*Identity, error) {
	if p.authorize != nil {
		var cancel context.CancelFunc
		var err error
		ctx, cancel, err = p.authorize(ctx, target)
		if err != nil {
			return nil, err
		}
		defer cancel()
	}
	host := target.Host
	var snmpIdentity *Identity
	var candidates []snmp.Config
	if !target.IsIPPUSB() {
		candidates = p.candidates(host)
	}
	for _, cfg := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		cfg.Context = ctx
		sess, err := p.dial(cfg)
		if err != nil {
			continue
		}
		ident, ok := identify(sess, p.definitions)
		_ = sess.Close()
		if ok {
			ident.Host, ident.Version, ident.Community = host, cfg.Version, cfg.Community
			ident.SNMPAvailable, ident.IdentitySource = true, IdentitySourceSNMP
			ident.IPPTarget = target
			if ident.Serial != "" {
				if isSpecificIPPTarget(target) || ident.Firmware == "" {
					snapshot, discoverErr := p.discoverIPP(ctx, target)
					matched := discoverErr == nil && snapshot.Serial == ident.Serial
					if !matched && isSpecificIPPTarget(target) {
						ident.IPPTarget = printeripp.Target{Host: host}
					}
					if matched && ident.Firmware == "" {
						ident.Firmware = snapshot.Firmware
					}
				}
				return &ident, nil
			}
			if snmpIdentity == nil {
				candidate := ident
				snmpIdentity = &candidate
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if snapshot, err := p.discoverIPP(ctx, target); err == nil && snapshot.Serial != "" {
		identity := mergeIPPIdentity(target, snmpIdentity, snapshot)
		return &identity, nil
	}
	if snmpIdentity != nil {
		return snmpIdentity, nil
	}
	return nil, ErrNoPrinter
}

func isSpecificIPPTarget(target printeripp.Target) bool {
	return target.ResourcePath != "" || target.Secure || target.IsIPPUSB()
}

func (p *Prober) discoverIPP(ctx context.Context, target printeripp.Target) (printeripp.Snapshot, error) {
	if p.ippTargetDiscover == nil {
		return printeripp.Snapshot{}, errors.New("IPP discovery is disabled")
	}
	snapshot, err := p.ippTargetDiscover(ctx, target)
	if err != nil {
		return printeripp.Snapshot{}, err
	}
	if target.IsIPPUSB() && snapshot.Serial != target.ConnectorSerial {
		return printeripp.Snapshot{}, errors.New("IPP-over-USB descriptor and printer serial disagree")
	}
	return snapshot, nil
}

func mergeIPPIdentity(target printeripp.Target, snmpIdentity *Identity, snapshot printeripp.Snapshot) Identity {
	identity := Identity{Host: target.Host}
	if snmpIdentity != nil {
		identity = *snmpIdentity
	}
	identity.Host = target.Host
	identity.Serial = snapshot.Serial
	identity.IdentitySource = IdentitySourceIPP
	identity.IPPTarget = target
	if identity.Manufacturer == "" {
		identity.Manufacturer = vendor.Detect("", snapshot.Manufacturer+" "+snapshot.Model)
	}
	if identity.Model == "" {
		identity.Model = normalize.PrinterModel(snapshot.Model)
	}
	if identity.Firmware == "" {
		identity.Firmware = snapshot.Firmware
	}
	return identity
}

// ADR-0101
func identify(sess snmp.Session, definitions modelDefinitionResolver) (Identity, bool) {
	baseline, err := snmp.CollectBaselineScalars(sess)
	if err != nil {
		return Identity{}, false
	}
	ident := Identity{
		SysObjectID:  baseline.SysObjectID,
		SysDescr:     baseline.SysDescr,
		Firmware:     baseline.Firmware,
		Manufacturer: baseline.Manufacturer,
		Model:        baseline.Model,
		Serial:       baseline.Serial,
	}
	if ident.SysObjectID == "" {
		return Identity{}, false
	}
	hasPrinterMIB := baseline.TotalCount != nil || baseline.PrinterStatusAvailable
	modelForMatch := ident.Model
	if modelForMatch == "" {
		modelForMatch = ident.SysDescr
	}
	counterStrategy := "builtin:auto"
	var serialOIDs []string
	var scalarCounter *modeldefs.ScalarCounterDefinition
	if definitions != nil {
		selection, matched, resolveErr := definitions.Resolve(modeldefs.Identity{
			Manufacturer: ident.Manufacturer,
			Model:        modelForMatch,
			SysObjectID:  ident.SysObjectID,
			SysDescr:     ident.SysDescr,
			Firmware:     ident.Firmware,
		})
		if resolveErr == nil && matched {
			counterStrategy = selection.CounterStrategy
			serialOIDs = selection.SerialOIDs
			scalarCounter = selection.ScalarCounter
		}
	}
	if !hasPrinterMIB {
		if total, counterErr := snmp.CollectMarkerLifeCount(sess); counterErr == nil && total != nil {
			hasPrinterMIB = true
		}
	}
	if ident.Serial == "" {
		ident.Serial = strings.TrimSpace(snmp.CollectStandardSerial(sess))
	}
	if !hasPrinterMIB || ident.Serial == "" {
		if counters, supported := snmp.CollectVendorCountersWithDefinition(
			sess, ident.Manufacturer, counterStrategy, scalarCounter,
		); supported {
			if counters.Total != nil || counters.SplitReported() || counters.TotalWithheld {
				hasPrinterMIB = true
			}
			if ident.Serial == "" {
				ident.Serial = strings.TrimSpace(counters.Serial)
			}
			if ident.Model == "" {
				ident.Model = strings.TrimSpace(counters.Model)
			}
		}
	}
	if ident.Serial == "" {
		ident.Serial = strings.TrimSpace(snmp.CollectDefinedSerial(sess, snmp.VendorSerialOIDs(ident.Manufacturer)))
	}
	if ident.Serial == "" {
		ident.Serial = strings.TrimSpace(snmp.CollectDefinedSerial(sess, serialOIDs))
	}
	if ident.Model == "" {
		ident.Model = strings.TrimSpace(ident.SysDescr)
	}
	if !hasPrinterMIB {
		return Identity{}, false
	}
	ident.Model = normalize.PrinterModel(ident.Model)
	return ident, true
}

// ADR-0101
func (p *Prober) Sweep(ctx context.Context, hosts []string, concurrency int, probeDelay time.Duration) []Identity {
	targets := make([]printeripp.Target, 0, len(hosts))
	for _, host := range hosts {
		targets = append(targets, printeripp.Target{Host: host})
	}
	return p.SweepTargets(ctx, targets, concurrency, probeDelay)
}

func (p *Prober) SweepTargets(
	ctx context.Context,
	targets []printeripp.Target,
	concurrency int,
	probeDelay time.Duration,
) []Identity {
	if concurrency < 1 {
		concurrency = 1
	}
	order := slices.Clone(targets)
	rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })

	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var found []Identity
	for _, target := range order {
		if ctx.Err() != nil {
			break
		}
		if probeDelay > 0 {
			timer := time.NewTimer(probeDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
			if ctx.Err() != nil {
				break
			}
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(candidate printeripp.Target) {
			defer wg.Done()
			defer func() { <-sem }()
			if ident, err := p.ProbeTarget(ctx, candidate); err == nil {
				mu.Lock()
				found = append(found, *ident)
				mu.Unlock()
			}
		}(target)
	}
	wg.Wait()
	return found
}
