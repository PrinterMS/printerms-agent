package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/commanddelivery"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/knownprinters"
	"github.com/PrinterMS/printerms-agent/internal/ledger"
	"github.com/PrinterMS/printerms-agent/internal/meterstate"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
	"github.com/PrinterMS/printerms-agent/internal/selfupdate"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/worklease"
)

const pollConcurrency = 16

const uploadSafetyInterval = 10 * time.Minute

const drainPageSize = 50

// ADR-0064
const anchorCheckInterval = time.Hour

const defaultAnchorDay = 28

const (
	tierCounters  = "counters"
	tierSupplies  = "supplies"
	tierStatus    = "status"
	tierHeartbeat = "heartbeat"
	tierDiscovery = "discovery"
)

const (
	roleActive  = config.RoleActive
	roleStandby = config.RoleStandby
)

var errSNMPUnavailable = errors.New("SNMP is unavailable for this IPP-discovered printer")

type Agent struct {
	ledger              *ledger.Ledger
	outboundObserver    func(original, sent proto.TelemetryBatch)
	workGate            worklease.Gate
	remoteApplyMu       sync.Mutex
	lastControlRequest  time.Time
	workPolicyMu        sync.Mutex
	workLeaseDurable    atomic.Bool
	workScopes          atomic.Pointer[workScope]
	effectiveScope      atomic.Pointer[effectiveScope]
	cfg                 *config.Config
	client              *client.Client
	deviceWalks         deviceWalkState
	queue               *queue.Queue
	prober              *discovery.Prober
	version             string
	host                string
	log                 *slog.Logger
	modelDefinitions    *modeldefs.Store
	shadowDefinitions   *modeldefs.Store
	updateManifests     *agentupdate.Store
	updateStatus        *agentupdate.StatusStore
	updatePlan          selfupdate.Plan
	heartbeatMu         sync.Mutex
	publicStatusMu      sync.Mutex
	publicStatus        publicStatusState
	updateHealthy       atomic.Bool
	updateRefreshMu     sync.Mutex
	updateRequests      chan client.RemoteUpdate
	updateCommitted     bool
	updateFirstSeen     *agentupdate.FirstSeenStore
	updateRetry         updateBackoff
	updateNow           func() time.Time
	ippTargetBrowser    discovery.IPPTargetBrowser
	ippUSBTargetBrowser discovery.IPPTargetBrowser
	wsdAddressBrowser   discovery.AddressBrowser
	knownPrinters       *knownprinters.Store
	// ADR-0069
	knownStateMu        sync.Mutex
	knownStateLastSaved time.Time
	// ADR-0067
	roleGateMu sync.RWMutex

	mu                  sync.Mutex
	devices             map[string]*device
	unidentified        map[string]*unidentifiedPrinter
	remoteCIDRs         []string
	remoteRejected      []string
	remoteUnparsed      int
	remoteIntervals     client.RemoteIntervals
	remoteWSDEnabled    *bool
	remoteIPPUSBEnabled *bool
	collectionPolicy    collectionPolicy
	anchorDay           int
	role                string

	// ADR-0068
	unauthorized          atomic.Bool
	outboxCapacityBlocked atomic.Bool
	outOfScopeDevices     atomic.Int64

	decommissioning atomic.Bool
	// ADR-0066
	tokenRotationMu sync.Mutex
	// ADR-0066
	authenticatedHeartbeatSeen atomic.Bool
	// ADR-0066
	tokenProtectionFailed atomic.Bool
	installDir            string

	discoveryCheckpoint       discoveryCheckpoint
	discoveryCheckpointLoaded bool
	discoveryObservation      atomic.Pointer[discoveryObservation]
	sweeping                  atomic.Bool
	discoveryRestart          atomic.Bool
	// ADR-0067
	steadyStateStarted  atomic.Bool
	commandMu           sync.Mutex
	commandInbox        *commanddelivery.Inbox
	commandRunning      atomic.Bool
	commandWG           sync.WaitGroup
	lastCommandResponse time.Time

	// ADR-0067
	remoteConfigSeen atomic.Bool

	reconfigMu sync.Mutex
	reconfigCh chan struct{}

	primeWG sync.WaitGroup

	dialFn              func(*device) (snmp.Session, error)
	spreadWaitFn        func(ctx context.Context, delay time.Duration) bool
	ippQueryFn          func(ctx context.Context, host, expectedSerial string) (printeripp.Snapshot, error)
	ippTargetDiscoverFn printeripp.TargetDiscoverFunc
	ippTargetCounterFn  printeripp.TargetQueryFunc
	ippTargetSuppliesFn printeripp.TargetQueryFunc
	ippTargetStatusFn   printeripp.TargetQueryFunc

	wake         chan struct{}
	newBatchID   func() string
	ackQueueItem func([]string) error

	baselines         map[string]resetstate.Baseline
	baselineStateMu   sync.Mutex
	meterMemory       map[string]meterstate.Memory
	meterMemoryDirty  bool
	meterMemoryMu     sync.Mutex
	reportLocationsMu sync.Mutex
	reportLocations   map[string]*time.Location

	activationWait   func(context.Context, time.Duration) bool
	activationOutput io.Writer

	evidence evidenceRuntime
}

type collectionPolicy struct {
	countersDisabled       bool
	suppliesDisabled       bool
	errorsDisabled         bool
	legacyCountersDisabled bool
}

type Option func(*Agent)

func WithLedger(l *ledger.Ledger) Option {
	return func(a *Agent) { a.ledger = l }
}

func WithModelDefinitions(store *modeldefs.Store) Option {
	return func(agent *Agent) { agent.modelDefinitions = store }
}

func WithShadowModelDefinitions(store *modeldefs.Store) Option {
	return func(agent *Agent) { agent.shadowDefinitions = store }
}

func WithUpdateManifests(store *agentupdate.Store) Option {
	return func(agent *Agent) { agent.updateManifests = store }
}

func WithUpdateStatus(store *agentupdate.StatusStore) Option {
	return func(agent *Agent) { agent.updateStatus = store }
}

func WithSelfUpdatePlan(plan selfupdate.Plan) Option {
	return func(agent *Agent) { agent.updatePlan = plan }
}

// ADR-0067
func New(cfg *config.Config, c *client.Client, q *queue.Queue, version string, log *slog.Logger, options ...Option) *Agent {
	hostname, _ := os.Hostname()
	if log != nil {
		reportBoundaryEvents(log)
	}
	prober := discovery.NewProber(discovery.AuditDialer(cfg.EnterpriseSubtree()), cfg.SNMP.Communities, cfg.SNMP.V3, cfg.SNMPTimeout(), cfg.SNMP.Retries)
	prober.SetMinVersion(cfg.SNMPMinVersion())
	ippCollector := printeripp.NewCollector(cfg.IPPSCertificatePins())
	storedBaselines, baselineErr := cfg.LoadResetBaselines()
	if baselineErr != nil && log != nil {
		log.Warn("reset-baseline state was partially or wholly rejected", slog.String("error", baselineErr.Error()))
	}
	baselines, aliasErr := canonicalBaselines(storedBaselines)
	if aliasErr != nil && log != nil {
		log.Warn("reset-baseline aliases were rejected", slog.String("error", aliasErr.Error()))
	}
	meterMemory, meterMemoryErr := cfg.LoadMeterMemory()
	if meterMemoryErr != nil && log != nil {
		log.Warn("meter memory was partially or wholly rejected", slog.String("error", meterMemoryErr.Error()))
	}
	persistedRole, roleErr := cfg.LoadAgentRole()
	if persistedRole == "" {
		persistedRole = roleStandby
	}
	if roleErr != nil && log != nil {
		log.Warn("agent role state was rejected; awaiting server assignment", slog.String("error", roleErr.Error()))
	}
	agent := &Agent{
		cfg: cfg, client: c, queue: q, prober: prober, version: version, host: hostname, log: log,
		devices: map[string]*device{}, anchorDay: defaultAnchorDay, role: persistedRole,
		reconfigCh: make(chan struct{}),
		wake:       make(chan struct{}, 1), newBatchID: randomID,
		baselines: baselines, meterMemory: meterMemory, ippTargetBrowser: discovery.NewMDNSBrowser(),
		ippUSBTargetBrowser: discovery.NewIPPUSBBrowser(),
		wsdAddressBrowser:   discovery.NewWSDiscoveryBrowser(),
		ippTargetDiscoverFn: ippCollector.DiscoverTarget,
		ippTargetCounterFn:  ippCollector.QueryCounterTarget,
		ippTargetSuppliesFn: ippCollector.QuerySuppliesTarget,
		ippTargetStatusFn:   ippCollector.QueryStatusTarget,
		knownPrinters:       knownprinters.NewStore(cfg.KnownDevicesPath()),
		installDir:          executableDirectory(),
	}
	agent.initEvidence(ippCollector.QueryEvidenceTarget)
	for _, option := range options {
		option(agent)
	}
	if agent.client != nil {
		agent.client.SetEnvelopeProtocols(agent.envelopeProtocols())
	}
	if agent.modelDefinitions != nil {
		agent.prober.SetModelDefinitions(agent.modelDefinitions)
	}
	if cfg.IPPEnabled() {
		agent.prober.SetIPPTargetDiscovery(ippCollector.DiscoverTarget)
	}
	agent.restoreWorkRequirement()
	agent.effectiveScope.Store(agent.initialEffectiveScope())
	return agent
}

// ADR-0064 ADR-0067
func (a *Agent) Run(ctx context.Context) error {
	if err := a.ensureEnrolled(ctx); err != nil {
		return err
	}
	ctx, cancelUpdates := context.WithCancel(ctx)
	a.updateRequests = make(chan client.RemoteUpdate, 1)
	var updateWG sync.WaitGroup
	updateWG.Add(1)
	go func() { defer updateWG.Done(); a.remoteUpdateLoop(ctx) }()
	defer func() { cancelUpdates(); updateWG.Wait() }()
	a.log.Info("agent enrolled; starting discovery + polling", slog.String("version", a.version))
	if a.cfg.SNMPV3Missing() {
		a.log.Error("snmp.min_version is v3 but snmp.v3 has no username: no printer is discovered " +
			"until SNMPv3 credentials are configured (the agent keeps sending heartbeats)")
	}
	a.sendInitialHeartbeat(ctx, sleepCtx)
	a.restoreKnownDevices()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		a.tickLoopFrom(ctx, a.tierNextRun(tierHeartbeat, false), a.sendHeartbeat, false)
	}()
	go func() { defer wg.Done(); a.uploadLoop(ctx) }()
	if a.cfg.StatusFile != "" {
		wg.Add(1)
		go func() { defer wg.Done(); a.checkNowLoop(ctx) }()
	}
	if a.currentRole() != roleStandby {
		if pending := a.pendingCatchupDevices(); len(pending) > 0 {
			a.log.Info("checking restored overdue printers before discovery", slog.Int("printers", len(pending)))
			a.pollStatusFor(ctx, pending, false)
		}
	}
	a.runDiscovery(ctx)
	a.checkAnchor(ctx)
	a.startSteadyState(ctx)

	// ADR-0064
	loops := []struct {
		next      func(lastRun time.Time) time.Time
		fn        func(context.Context)
		fromStart bool
	}{
		{a.tierNextRun(tierDiscovery, false), a.runDiscovery, false},
		{a.tierNextRun(tierCounters, true), a.pollCounters, true},
		{a.tierNextRun(tierSupplies, true), a.pollSupplies, true},
		{a.tierNextRun(tierStatus, false), a.pollStatus, false},
		{func(lastRun time.Time) time.Time { return lastRun.Add(anchorCheckInterval) }, a.checkAnchor, false},
	}
	for _, l := range loops {
		wg.Add(1)
		go func(next func(time.Time) time.Time, fn func(context.Context), fromStart bool) {
			defer wg.Done()
			a.tickLoopFrom(ctx, next, fn, fromStart)
		}(l.next, l.fn, l.fromStart)
	}
	wg.Wait()
	a.commandWG.Wait()
	a.primeWG.Wait()
	return nil
}

// ADR-0066
func (a *Agent) ensureEnrolled(ctx context.Context) error {
	token, err := a.cfg.TokenState()
	if err != nil {
		return err
	}
	if token != "" {
		a.client.SetToken(token)
		return nil
	}
	if a.cfg.EnrollmentCode == "" {
		if a.cfg.InstallationTicket != "" {
			return deviceauth.Activate(ctx, a.cfg, a.client, a.host, a.log, nil)
		}
		return a.activatePublicly(ctx)
	}
	if err := a.cfg.EnsureDataDirWritable(); err != nil {
		return err
	}
	backoff := time.Duration(0)
	for {
		resp, err := a.client.Enroll(ctx, a.cfg.EnrollmentCode, a.host)
		if err == nil {
			if serr := a.cfg.SaveToken(resp.Token); serr != nil {
				return fmt.Errorf("persist device token: %w", serr)
			}
			a.client.SetToken(resp.Token)
			a.log.Info("enrolled with PrinterMS", slog.String("agentId", resp.AgentID), slog.String("tokenPrefix", resp.TokenPrefix))
			return nil
		}
		if errors.Is(err, client.ErrRejected) || errors.Is(err, client.ErrUnauthorized) {
			return fmt.Errorf("enrollment code rejected (expired or already used); issue a new code on the Agents page: %w", err)
		}
		backoff = nextBackoff(backoff)
		a.log.Warn("enrollment failed; will retry", slog.String("error", err.Error()), slog.Duration("retryIn", backoff))
		if !sleepCtx(ctx, backoff) {
			return ctx.Err()
		}
	}
}
