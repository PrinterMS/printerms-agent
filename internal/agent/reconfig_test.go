package agent

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

type tokenRotationRoundTripFunc func(*http.Request) (*http.Response, error)

func (f tokenRotationRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestPendingTokenRotationPersistsThenProvesNewCredential(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}
	if err := a.cfg.SaveToken("dca_live_old"); err != nil {
		t.Fatalf("SaveToken(old): %v", err)
	}
	var authorization string
	httpClient := &http.Client{Transport: tokenRotationRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		authorization = request.Header.Get("Authorization")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{}`)),
			Request:    request,
		}, nil
	})}
	a.client = client.New("https://api.example.test", "1.3.0", client.WithHTTPClient(httpClient), client.WithToken("dca_live_old"))

	a.applyPendingTokenRotation(context.Background(), &client.RemoteTokenRotation{Token: "dca_live_new", RequestedAt: time.Now().UTC()})

	if got := a.cfg.LoadToken(); got != "dca_live_new" {
		t.Fatalf("persisted token = %q, want replacement", got)
	}
	if got := a.client.Token(); got != "dca_live_new" {
		t.Fatalf("runtime token = %q, want replacement", got)
	}
	if authorization != "Bearer dca_live_new" {
		t.Fatalf("proof authorization = %q, want replacement token", authorization)
	}
}

func TestRemoteIntervalsAreClampedAtAgentBoundary(t *testing.T) {
	a := newTestAgent(t)
	intervals := client.RemoteIntervals{
		CountersMinutes: 1, SuppliesMinutes: 999999, StatusMinutes: 999999,
		HeartbeatMinutes: 999999, DiscoveryMinutes: 1,
	}
	a.applyRemoteConfig(client.RemoteConfig{Intervals: &intervals})

	a.mu.Lock()
	got := a.remoteIntervals
	a.mu.Unlock()
	if got.CountersMinutes != config.MinCounterIntervalMinutes ||
		got.SuppliesMinutes != config.MaxSupplyIntervalMinutes ||
		got.StatusMinutes != config.MaxStatusIntervalMinutes ||
		got.HeartbeatMinutes != config.MaxHeartbeatIntervalMinutes ||
		got.DiscoveryMinutes != config.MinDiscoveryIntervalMinutes {
		t.Fatalf("remote intervals escaped local bounds: %+v", got)
	}
}

func TestMalformedRemoteScheduleFallsBackToLocalSchedule(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{}
	a.cfg.Intervals.ReportTime = "08:00"
	a.cfg.Intervals.Timezone = "Europe/Budapest"

	a.applyRemoteConfig(client.RemoteConfig{Intervals: &client.RemoteIntervals{
		ReportTime: "25:99",
		Timezone:   "not/a-real-timezone",
	}})

	hour, minute := a.effectiveReportTime()
	if hour != 8 || minute != 0 {
		t.Fatalf("effective report time = %02d:%02d, want local 08:00", hour, minute)
	}
	if timezone := a.effectiveReportLocation().String(); timezone != "Europe/Budapest" {
		t.Fatalf("effective report timezone = %q, want local Europe/Budapest", timezone)
	}

	a.mu.Lock()
	remoteIntervals := a.remoteIntervals
	a.mu.Unlock()
	if remoteIntervals.ReportTime != "" || remoteIntervals.Timezone != "" {
		t.Fatalf("malformed remote schedule survived normalization: %+v", remoteIntervals)
	}
}

func TestValidRemoteScheduleIsCanonicalized(t *testing.T) {
	intervals := normalizeRemoteIntervals(client.RemoteIntervals{
		ReportTime: " 9:15 ",
		Timezone:   " Europe/Budapest ",
	})

	if intervals.ReportTime != "09:15" {
		t.Fatalf("normalized report time = %q, want 09:15", intervals.ReportTime)
	}
	if intervals.Timezone != "Europe/Budapest" {
		t.Fatalf("normalized timezone = %q, want Europe/Budapest", intervals.Timezone)
	}
}

func TestRemoteCollectionDefaultsEnabledAndHonorsExplicitDisables(t *testing.T) {
	a := newTestAgent(t)
	for _, tier := range []string{tierCounters, tierSupplies, tierStatus} {
		if !a.collectionEnabled(tier) {
			t.Fatalf("zero-value collection policy disabled %s", tier)
		}
	}

	disabled := false
	enabled := true
	a.applyRemoteConfig(client.RemoteConfig{Collection: &client.RemoteCollection{
		CountersEnabled: &disabled,
		SuppliesEnabled: &enabled,
		ErrorsEnabled:   &disabled,
	}})
	if a.collectionEnabled(tierCounters) || !a.collectionEnabled(tierSupplies) || a.collectionEnabled(tierStatus) {
		t.Fatalf("remote collection policy not applied: %+v", a.collectionPolicy)
	}

	a.applyRemoteConfig(client.RemoteConfig{Collection: &client.RemoteCollection{CountersEnabled: &enabled}})
	for _, tier := range []string{tierCounters, tierSupplies, tierStatus} {
		if !a.collectionEnabled(tier) {
			t.Fatalf("partial collection policy disabled default tier %s", tier)
		}
	}

	a.applyRemoteConfig(client.RemoteConfig{Collection: &client.RemoteCollection{CountersEnabled: &disabled}})
	a.applyRemoteConfig(client.RemoteConfig{})
	for _, tier := range []string{tierCounters, tierSupplies, tierStatus} {
		if !a.collectionEnabled(tier) {
			t.Fatalf("removed collection policy did not restore default tier %s", tier)
		}
	}
}

func TestApplyRemoteConfigCIDRChange(t *testing.T) {
	a := &Agent{reconfigCh: make(chan struct{})}
	if a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"10.0.0.0/24"}}) {
		t.Fatal("first CIDR fetch after boot must not trigger a sweep")
	}
	if a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"10.0.0.0/24"}}) {
		t.Fatal("unchanged CIDRs must not trigger a sweep")
	}
	if !a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"10.0.0.0/24", "192.168.100.0/24"}}) {
		t.Fatal("a changed sweep scope must trigger an immediate sweep")
	}
	if a.applyRemoteConfig(client.RemoteConfig{}) {
		t.Fatal("an empty remote config keeps the scope and must not trigger a sweep")
	}
}

func TestApplyRemoteConfigRejectsInvalidControlState(t *testing.T) {
	a := newTestAgent(t)
	a.role = roleStandby
	a.anchorDay = 15
	a.remoteCIDRs = []string{"10.0.0.0/24"}

	if a.applyRemoteConfig(client.RemoteConfig{
		CIDRs:            []string{"not-a-network"},
		BillingAnchorDay: 99,
		Role:             "unexpected-role",
	}) {
		t.Fatal("invalid control state must not request discovery")
	}

	a.mu.Lock()
	role, anchorDay := a.role, a.anchorDay
	cidrs := append([]string(nil), a.remoteCIDRs...)
	a.mu.Unlock()
	if role != roleStandby || anchorDay != 15 || len(cidrs) != 1 || cidrs[0] != "10.0.0.0/24" {
		t.Fatalf("invalid control state replaced last-known-good values: role=%q anchor=%d cidrs=%v",
			role, anchorDay, cidrs)
	}
}

func TestApplyRemoteConfigCanonicalizesValidControlState(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}
	a.role = roleStandby
	a.anchorDay = 15
	a.remoteCIDRs = []string{"10.0.0.0/24"}

	if !a.applyRemoteConfig(client.RemoteConfig{
		CIDRs:            []string{" 10.1.2.9/24 ", "10.1.2.0/24", " 10.9.9.7 ", " 192.0.2.7 "},
		BillingAnchorDay: 31,
		Role:             " active ",
	}) {
		t.Fatal("standby promotion and changed valid scope must request discovery")
	}

	a.mu.Lock()
	role, anchorDay := a.role, a.anchorDay
	cidrs := append([]string(nil), a.remoteCIDRs...)
	a.mu.Unlock()
	if role != roleActive || anchorDay != 31 {
		t.Fatalf("valid control state not applied: role=%q anchor=%d", role, anchorDay)
	}
	if len(cidrs) != 2 || cidrs[0] != "10.1.2.0/24" || cidrs[1] != "10.9.9.7" {
		t.Fatalf("normalized remote CIDRs = %v", cidrs)
	}
	persistedRole, err := a.cfg.LoadAgentRole()
	if err != nil || persistedRole != roleActive {
		t.Fatalf("persisted role = %q, %v, want active", persistedRole, err)
	}
	if rejected := rejectedCIDRsOf(t, a); !slices.Equal(rejected, []string{"192.0.2.7"}) {
		t.Fatalf("rejected cloud ranges = %v, want [192.0.2.7]", rejected)
	}
}

func TestNewRestoresPersistedStandbyRole(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	if err := cfg.SaveAgentRole(roleStandby); err != nil {
		t.Fatalf("SaveAgentRole() error = %v", err)
	}

	restarted := New(cfg, nil, nil, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if role := restarted.currentRole(); role != roleStandby {
		t.Fatalf("role after offline restart = %q, want persisted standby", role)
	}
}

func TestStandbyCannotAdmitNewTelemetry(t *testing.T) {
	a := newTestAgent(t)
	a.role = roleStandby

	if a.enqueue(validStatusBatch("standby-batch")) {
		t.Fatal("standby admitted a new telemetry batch")
	}
	if stats, err := a.queue.Stats(); err != nil || stats.PendingBatches != 0 {
		t.Fatalf("standby outbox length = %d, %v, want 0", stats.PendingBatches, err)
	}

	a.applyRemoteConfig(client.RemoteConfig{Role: roleActive})
	if !a.enqueue(validStatusBatch("active-batch")) {
		t.Fatal("promoted active node did not admit telemetry")
	}
}

func validStatusBatch(batchID string) proto.TelemetryBatch {
	return proto.TelemetryBatch{
		BatchID: batchID,
		Kind:    proto.KindStatus,
		Statuses: []proto.DeviceStatus{{
			Device: proto.DeviceRef{Serial: "SERIAL-1"}, CapturedAt: time.Now().UTC(),
		}},
	}
}

func TestApplyRemoteConfigStandbyPromotionRequestsImmediateDiscovery(t *testing.T) {
	a := newTestAgent(t)
	a.role = roleStandby
	if !a.applyRemoteConfig(client.RemoteConfig{Role: roleActive}) {
		t.Fatal("standby-to-active promotion must request immediate discovery")
	}
	if a.applyRemoteConfig(client.RemoteConfig{Role: roleActive}) {
		t.Fatal("unchanged active role must not request another discovery")
	}
}

func TestApplyRemoteConfigWSDiscoveryPolicyChangeRequestsImmediateDiscovery(t *testing.T) {
	a := newTestAgent(t)
	enabled := true
	if !a.applyRemoteConfig(client.RemoteConfig{
		Discovery: &client.RemoteDiscovery{WSDiscoveryEnabled: &enabled},
	}) {
		t.Fatal("enabling WS-Discovery must request an immediate discovery pass")
	}
	if a.applyRemoteConfig(client.RemoteConfig{
		Discovery: &client.RemoteDiscovery{WSDiscoveryEnabled: &enabled},
	}) {
		t.Fatal("an unchanged WS-Discovery policy must not request another pass")
	}
	if !a.effectiveWSDEnabled() {
		t.Fatal("remote WS-Discovery opt-in was not applied")
	}
	disabled := false
	if !a.applyRemoteConfig(client.RemoteConfig{
		Discovery: &client.RemoteDiscovery{WSDiscoveryEnabled: &disabled},
	}) || a.effectiveWSDEnabled() {
		t.Fatal("explicit remote false must disable WS-Discovery and request a policy refresh")
	}
}

func TestApplyRemoteConfigIPPUSBPolicyChangeRequestsImmediateDiscovery(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{}
	enabled := true
	if !a.applyRemoteConfig(client.RemoteConfig{
		LocalConnector: &client.RemoteLocalConnector{IPPUSBEnabled: &enabled},
	}) {
		t.Fatal("enabling IPP-over-USB must request an immediate discovery pass")
	}
	if !a.effectiveIPPUSBEnabled() {
		t.Fatal("remote IPP-over-USB opt-in was not applied")
	}
	disabled := false
	if !a.applyRemoteConfig(client.RemoteConfig{
		LocalConnector: &client.RemoteLocalConnector{IPPUSBEnabled: &disabled},
	}) || a.effectiveIPPUSBEnabled() {
		t.Fatal("explicit remote false must disable IPP-over-USB and request a refresh")
	}
}

func TestReconfigBroadcastWakesWaiters(t *testing.T) {
	a := &Agent{reconfigCh: make(chan struct{})}

	wait := a.reconfigWait()
	woke := make(chan struct{})
	go func() {
		<-wait
		close(woke)
	}()

	a.reconfigBroadcast()

	select {
	case <-woke:
	case <-time.After(time.Second):
		t.Fatal("broadcast did not wake the waiter")
	}

	select {
	case <-a.reconfigWait():
		t.Fatal("reconfig channel should be open after broadcast")
	default:
	}
}

func TestTickLoopPromptlyRearmsAfterIntervalBroadcast(t *testing.T) {
	a := &Agent{reconfigCh: make(chan struct{})}
	var intervalNanos atomic.Int64
	intervalNanos.Store(int64(time.Hour))
	nextEvaluated := make(chan struct{}, 1)
	next := func(lastRun time.Time) time.Time {
		select {
		case nextEvaluated <- struct{}{}:
		default:
		}
		return lastRun.Add(time.Duration(intervalNanos.Load()))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ran := make(chan struct{}, 1)
	go a.tickLoopFrom(ctx, next, func(context.Context) {
		select {
		case ran <- struct{}{}:
		default:
		}
	}, false)

	select {
	case <-nextEvaluated:
	case <-time.After(time.Second):
		t.Fatal("tick loop did not arm its initial timer")
	}
	intervalNanos.Store(int64(time.Millisecond))
	a.reconfigBroadcast()

	select {
	case <-ran:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("shortened interval remained behind the stale timer after broadcast")
	}
}
