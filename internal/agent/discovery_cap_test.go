package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/knownprinters"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func scopedAgent(t *testing.T, cidrs ...string) *Agent {
	t.Helper()
	a := newTestAgent(t)
	a.cfg = knownPrinterTestConfig(t.TempDir())
	a.cfg.CIDRs = slices.Clone(cidrs)
	a.baselines = map[string]resetstate.Baseline{}
	a.knownPrinters = knownprinters.NewStore(a.cfg.KnownDevicesPath())
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: cidrs})
	if got := a.effectiveCIDRs(); !slices.Equal(got, cidrs) {
		t.Fatalf("fixture scope = %v, want %v", got, cidrs)
	}
	return a
}

func addScopeTestDevice(a *Agent, serial, host string) *device {
	d := &device{
		serial: serial, host: host, manufacturer: "Example", model: "Scope Printer",
		identitySource: discovery.IdentitySourceSNMP, snmpAvailable: true, version: snmp.V2c, community: "public",
	}
	a.devices[deviceKey(d.manufacturer, d.serial)] = d
	return d
}

type dialRecorder struct {
	mu    sync.Mutex
	hosts map[string]int
}

func newDialRecorder(a *Agent) *dialRecorder {
	r := &dialRecorder{hosts: map[string]int{}}
	a.dialFn = func(d *device) (snmp.Session, error) {
		r.mu.Lock()
		r.hosts[d.host]++
		r.mu.Unlock()
		return &tierFakeSession{serial: d.serial, printerStatus: 3, lifeCount: 4321, tonerLevel: 60}, nil
	}
	return r
}

func (r *dialRecorder) count(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hosts[host]
}

func pollEveryTier(a *Agent, devs []*device) {
	ctx := context.Background()
	a.pollCountersFor(ctx, devs, true)
	a.pollSuppliesFor(ctx, devs, true)
	a.pollStatusFor(ctx, devs, true)
}

func counterSerials(t *testing.T, a *Agent) []string {
	t.Helper()
	var serials []string
	for _, batch := range batchesOfKind(t, a, proto.KindCounters) {
		for _, reading := range batch.Counters {
			serials = append(serials, reading.Device.Serial)
		}
	}
	return serials
}

func TestPollingNeverContactsDevicesOutsideTheEffectiveScope(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")
	recorder := newDialRecorder(a)
	inside := addScopeTestDevice(a, "SCOPE-IN", "192.168.1.20")
	public := addScopeTestDevice(a, "SCOPE-PUBLIC", "8.8.8.8")
	otherLAN := addScopeTestDevice(a, "SCOPE-OTHER-LAN", "10.1.1.5")
	metadata := addScopeTestDevice(a, "SCOPE-METADATA", "169.254.169.254")
	loopback := addScopeTestDevice(a, "SCOPE-LOOPBACK", "127.0.0.9")

	pollEveryTier(a, []*device{inside, public, otherLAN, metadata, loopback})

	for _, host := range []string{"8.8.8.8", "10.1.1.5", "169.254.169.254", "127.0.0.9"} {
		if got := recorder.count(host); got != 0 {
			t.Errorf("%s was contacted %d times although it lies outside the effective scope", host, got)
		}
	}
	if recorder.count("192.168.1.20") == 0 {
		t.Fatal("the in-scope printer was never polled; the fixture proves nothing")
	}
	if serials := counterSerials(t, a); !slices.Equal(serials, []string{"SCOPE-IN"}) {
		t.Fatalf("counter readings uploaded for %v, want only SCOPE-IN", serials)
	}
}

func TestScopeChangeStopsPollingOfRegisteredDevices(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")
	recorder := newDialRecorder(a)
	d := addScopeTestDevice(a, "SCOPE-MOVED", "192.168.1.20")

	pollEveryTier(a, []*device{d})
	before := recorder.count("192.168.1.20")
	if before == 0 {
		t.Fatal("the printer was not polled inside its scope; the fixture proves nothing")
	}

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.2.0/24"}})
	pollEveryTier(a, []*device{d})
	if after := recorder.count("192.168.1.20"); after != before {
		t.Fatalf("printer polled %d more times after the scope moved away from it", after-before)
	}

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/24"}})
	pollEveryTier(a, []*device{d})
	if recorder.count("192.168.1.20") == before {
		t.Fatal("polling did not resume when the scope covered the printer again")
	}
}

func TestRestoreKnownDevicesSkipsHostsOutsideTheScope(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")
	now := time.Now().UTC()
	if err := a.knownPrinters.Save([]knownprinters.Hint{
		knownSNMPHint("KEEP", "192.168.1.20", now.Add(-time.Hour)),
		knownSNMPHint("PUBLIC", "8.8.8.8", now.Add(-time.Hour)),
		knownSNMPHint("OTHER-LAN", "10.1.1.5", now.Add(-time.Hour)),
	}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	a.restoreKnownDevices()

	restored := a.snapshotDevices()
	if len(restored) != 1 || restored[0].serial != "KEEP" {
		var serials []string
		for _, d := range restored {
			serials = append(serials, d.serial+"@"+d.host)
		}
		t.Fatalf("restored %v, want only KEEP", serials)
	}
}

func TestRestoredPublicPrinterIsNeverPolled(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")
	recorder := newDialRecorder(a)
	now := time.Now().UTC()
	if err := a.knownPrinters.Save([]knownprinters.Hint{
		knownSNMPHint("RESTORED-PUBLIC", "8.8.8.8", now.Add(-time.Hour)),
		knownSNMPHint("RESTORED-LAN", "192.168.1.30", now.Add(-time.Hour)),
	}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	a.restoreKnownDevices()
	pollEveryTier(a, a.snapshotDevices())

	if got := recorder.count("8.8.8.8"); got != 0 {
		t.Fatalf("restored public printer received %d SNMP sessions", got)
	}
	if recorder.count("192.168.1.30") == 0 {
		t.Fatal("restored in-scope printer was never polled; the fixture proves nothing")
	}
}

func TestDiscoverWSDAddressesDropsHostsOutsideTheScope(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")
	a.cfg.Discovery.WSDiscoveryEnabled = true
	browser := &fixedAddressBrowser{addresses: []string{"172.20.0.5", "192.168.1.77", "169.254.169.254", "127.0.0.1", "8.8.8.8"}}
	a.wsdAddressBrowser = browser

	got := a.discoverWSDAddresses(context.Background(), a.effectiveCIDRs())
	if browser.calls != 1 {
		t.Fatalf("browser calls = %d, want 1", browser.calls)
	}
	if !slices.Equal(got, []string{"192.168.1.77"}) {
		t.Fatalf("discoverWSDAddresses() = %v, want only 192.168.1.77", got)
	}
}

func TestDiscoverWSDAddressesWithoutSnapshotStillDropsDeniedHosts(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = knownPrinterTestConfig(t.TempDir())
	a.cfg.Discovery.WSDiscoveryEnabled = true
	a.wsdAddressBrowser = &fixedAddressBrowser{addresses: []string{"169.254.169.254", "127.0.0.1", "192.168.1.20", "8.8.8.8"}}

	got := a.discoverWSDAddresses(context.Background(), []string{"192.168.1.0/24"})
	if !slices.Equal(got, []string{"192.168.1.20", "8.8.8.8"}) {
		t.Fatalf("discoverWSDAddresses() = %v", got)
	}
}

func TestDiscoverIPPTargetsDropsHostsOutsideTheScopeButKeepsTheUSBConnector(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")
	a.ippTargetBrowser = &fixedIPPTargetBrowser{targets: []printeripp.Target{
		{Host: "172.20.0.9", ResourcePath: "/ipp/print"},
		{Host: "192.168.1.20", ResourcePath: "/ipp/print"},
		{Host: "169.254.169.254", ResourcePath: "/ipp/print"},
	}}

	got := a.discoverIPPTargets(context.Background(), a.effectiveCIDRs())
	if len(got) != 1 || got[0].Host != "192.168.1.20" {
		t.Fatalf("discoverIPPTargets() = %+v, want only 192.168.1.20", got)
	}

	usb, err := printeripp.NewIPPUSBTarget("127.0.0.1", 60042, "/ipp/print", "USB-SERIAL", "0482&069d")
	if err != nil {
		t.Fatalf("NewIPPUSBTarget() error = %v", err)
	}
	a.cfg.LocalConnector.IPPUSBEnabled = true
	a.ippUSBTargetBrowser = &fixedIPPTargetBrowser{targets: []printeripp.Target{usb}}
	if targets := a.discoverIPPUSBTargets(context.Background()); len(targets) != 1 || !targets[0].IsIPPUSB() {
		t.Fatalf("the IPP-over-USB connector was filtered by the network scope: %+v", targets)
	}
}

func TestDiscoverySweepNeverProbesWSDHostOutsideTheScope(t *testing.T) {
	a := discoveryProgressAgent(t, t.TempDir())
	a.cfg.CIDRs = []string{"192.168.1.0/29"}
	a.cfg.Discovery.WSDiscoveryEnabled = true
	a.wsdAddressBrowser = &fixedAddressBrowser{addresses: []string{"172.20.0.5", "169.254.169.254"}}
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/29"}})

	var mu sync.Mutex
	probed := map[string]int{}
	a.prober = discovery.NewProber(func(cfg snmp.Config) (snmp.Session, error) {
		mu.Lock()
		probed[cfg.Host]++
		mu.Unlock()
		return nil, errors.New("offline")
	}, []string{"public"}, nil, time.Millisecond, 0)

	if !a.attemptDiscovery(context.Background()) {
		t.Fatal("the sweep did not complete")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, host := range []string{"172.20.0.5", "169.254.169.254"} {
		if probed[host] != 0 {
			t.Errorf("%s was probed %d times although it lies outside the effective scope", host, probed[host])
		}
	}
	inScope := 0
	for host, n := range probed {
		if host != "172.20.0.5" && host != "169.254.169.254" {
			inScope += n
		}
	}
	if inScope == 0 {
		t.Fatal("no in-scope host was probed; the fixture proves nothing")
	}
}

func TestDeviceWalkRefusesAHostOutsideTheScope(t *testing.T) {
	session := &walkFakeSession{serial: "G1234567890", status: 3, mib: printerMIB()}
	a := walkTestAgent(t, session)
	key := deviceKey("Ricoh", "G1234567890")
	printer := a.devices[key]
	printer.host = "10.20.0.40"
	var dials int
	a.dialFn = func(*device) (snmp.Session, error) { dials++; return session, nil }
	request := client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1234567890", Manufacturer: "Ricoh"}

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/24"}})
	if _, reason := a.performDeviceWalk(context.Background(), request); reason != walkFailDeviceNotFound {
		t.Fatalf("walk for a pruned printer: reason = %q, want %s", reason, walkFailDeviceNotFound)
	}
	a.mu.Lock()
	a.devices[key] = printer
	a.mu.Unlock()
	upload, reason := a.performDeviceWalk(context.Background(), request)
	if reason != "rejected_scope" {
		t.Fatalf("reason = %q, want rejected_scope", reason)
	}
	if dials != 0 {
		t.Fatalf("a walk outside the scope opened %d SNMP sessions", dials)
	}
	if !reflect.DeepEqual(upload, client.DeviceWalkUpload{}) {
		t.Fatalf("a refused walk produced an upload: %+v", upload)
	}

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"10.20.0.0/24"}})
	if _, reason = a.performDeviceWalk(context.Background(), request); reason != "" {
		t.Fatalf("a walk inside the scope was refused: %q", reason)
	}
	if dials == 0 {
		t.Fatal("the in-scope walk never reached the printer")
	}
}

func TestIPPUSBDeviceIsStillPolledWhenTheNetworkScopeExcludesLoopback(t *testing.T) {
	a := scopedAgent(t, "192.168.1.0/24")
	usb, err := printeripp.NewIPPUSBTarget("127.0.0.1", 60042, "/ipp/print", "USB-POLL-1", "1234&abcd")
	if err != nil {
		t.Fatalf("NewIPPUSBTarget() error = %v", err)
	}
	var queried int
	a.ippQueryFn = func(_ context.Context, host, serial string) (printeripp.Snapshot, error) {
		queried++
		total := int64(555)
		return printeripp.Snapshot{Serial: serial, Counter: &total}, nil
	}
	d := &device{
		serial: "USB-POLL-1", host: "127.0.0.1", manufacturer: "Example", model: "USB Printer",
		identitySource: discovery.IdentitySourceIPP, ippTarget: usb,
	}
	a.devices[deviceKey(d.manufacturer, d.serial)] = d

	answered := a.pollCountersFor(context.Background(), []*device{d}, true)
	if queried == 0 || len(answered) != 1 {
		t.Fatalf("IPP-over-USB printer was not polled: queries=%d answered=%v", queried, answered)
	}
}

func cappedAgent(t *testing.T, policy string, local ...string) *Agent {
	t.Helper()
	a := newTestAgent(t)
	a.cfg = knownPrinterTestConfig(t.TempDir())
	a.cfg.CIDRs = slices.Clone(local)
	a.cfg.RemoteConfig.ScanRanges = policy
	a.baselines = map[string]resetstate.Baseline{}
	a.knownPrinters = knownprinters.NewStore(a.cfg.KnownDevicesPath())
	a.effectiveScope.Store(a.initialEffectiveScope())
	return a
}

func heartbeatFields(t *testing.T, a *Agent) map[string]any {
	t.Helper()
	raw, err := json.Marshal(a.heartbeatHealth())
	if err != nil {
		t.Fatalf("marshal heartbeat health: %v", err)
	}
	fields := map[string]any{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal heartbeat health: %v", err)
	}
	return fields
}

func rejectedCIDRsOf(t *testing.T, a *Agent) []string {
	t.Helper()
	list, _ := heartbeatFields(t, a)["rejected_cidrs"].([]any)
	var out []string
	for _, item := range list {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("rejected_cidrs entry %v is not a string", item)
		}
		out = append(out, text)
	}
	slices.Sort(out)
	return out
}

func numberField(fields map[string]any, name string) int {
	value, _ := fields[name].(float64)
	return int(value)
}

func remoteList(a *Agent) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.remoteCIDRs)
}

func TestOpenPolicyDropsAndReportsRangesTheCloudRuleRefuses(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyOpen, "192.168.1.0/24")

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{
		"8.8.8.0/24", "169.254.169.254", "not-a-cidr", "10.0.0.0/8", "127.0.0.0/24", "192.168.1.0/25",
	}})

	if got := remoteList(a); !slices.Equal(got, []string{"192.168.1.0/25"}) {
		t.Fatalf("cloud list in use = %v, want only 192.168.1.0/25", got)
	}
	want := []string{"10.0.0.0/8", "127.0.0.0/24", "169.254.169.254", "8.8.8.0/24"}
	if got := rejectedCIDRsOf(t, a); !slices.Equal(got, want) {
		t.Fatalf("rejected_cidrs = %v, want %v", got, want)
	}
	if got := numberField(heartbeatFields(t, a), "rejected_cidrs_unparsed"); got != 1 {
		t.Fatalf("rejected_cidrs_unparsed = %d, want 1 (not-a-cidr is counted, not listed)", got)
	}
	for _, entry := range rejectedCIDRsOf(t, a) {
		if strings.Contains(entry, "not-a-cidr") {
			t.Fatalf("an unparseable entry was listed as rejected: %q", entry)
		}
	}
}

func TestBoundedPolicyKeepsOnlyCloudRangesInsideTheLocalAllowance(t *testing.T) {
	tests := []struct {
		name         string
		local        []string
		cloud        []string
		wantRemote   []string
		wantEffected []string
		wantRejected []string
	}{
		{
			name:  "private range outside the local allowance",
			local: []string{"192.168.1.0/24"}, cloud: []string{"10.0.0.0/8", "10.0.0.0/24", "192.168.1.0/25"},
			wantRemote: []string{"192.168.1.0/25"}, wantEffected: []string{"192.168.1.0/25"},
			wantRejected: []string{"10.0.0.0/24", "10.0.0.0/8"},
		},
		{
			name:  "a cloud range broader than the local allowance is not inside it",
			local: []string{"192.168.1.0/24"}, cloud: []string{"192.168.0.0/16"},
			wantRemote: []string{}, wantEffected: []string{"192.168.1.0/24"},
			wantRejected: []string{"192.168.0.0/16"},
		},
		{
			name:  "exact local addresses and prefixes both bound the cloud list",
			local: []string{"192.168.1.0/24", "192.168.2.7"}, cloud: []string{"192.168.2.7", "192.168.2.8", "192.168.1.77"},
			wantRemote: []string{"192.168.2.7", "192.168.1.77"}, wantEffected: []string{"192.168.2.7", "192.168.1.77"},
			wantRejected: []string{"192.168.2.8"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := cappedAgent(t, config.ScanRangePolicyBounded, tt.local...)
			a.applyRemoteConfig(client.RemoteConfig{CIDRs: tt.cloud})

			got := remoteList(a)
			if got == nil || !slices.Equal(got, tt.wantRemote) {
				t.Fatalf("cloud list in use = %#v, want %#v (an empty result is an explicit empty list, not nil)", got, tt.wantRemote)
			}
			if eff := a.effectiveCIDRs(); !slices.Equal(eff, tt.wantEffected) {
				t.Fatalf("effectiveCIDRs() = %v, want %v", eff, tt.wantEffected)
			}
			wantRejected := slices.Clone(tt.wantRejected)
			slices.Sort(wantRejected)
			if rejected := rejectedCIDRsOf(t, a); !slices.Equal(rejected, wantRejected) {
				t.Fatalf("rejected_cidrs = %v, want %v", rejected, wantRejected)
			}
		})
	}
}

func TestLockedPolicyUsesNoCloudRange(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyLocked, "192.168.1.0/24")

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/25", "10.0.0.0/24"}})

	if got := remoteList(a); got == nil || len(got) != 0 {
		t.Fatalf("cloud list in use = %#v, want an explicit empty list", got)
	}
	if got := a.effectiveCIDRs(); !slices.Equal(got, []string{"192.168.1.0/24"}) {
		t.Fatalf("effectiveCIDRs() = %v, want the local allowance", got)
	}
	if got, want := rejectedCIDRsOf(t, a), []string{"10.0.0.0/24", "192.168.1.0/25"}; !slices.Equal(got, want) {
		t.Fatalf("rejected_cidrs = %v, want %v", got, want)
	}
}

func TestCloudDiscoveryOptInIsIgnoredUnderBoundedAndLocked(t *testing.T) {
	yes, no := true, false
	enable := client.RemoteConfig{
		CIDRs:          []string{"192.168.1.0/25"},
		Discovery:      &client.RemoteDiscovery{WSDiscoveryEnabled: &yes},
		LocalConnector: &client.RemoteLocalConnector{IPPUSBEnabled: &yes},
	}

	open := cappedAgent(t, config.ScanRangePolicyOpen, "192.168.1.0/24")
	open.applyRemoteConfig(enable)
	if !open.effectiveWSDEnabled() || !open.effectiveIPPUSBEnabled() {
		t.Fatalf("open policy ignored the cloud opt-in: wsd=%v ippusb=%v; the control case proves nothing",
			open.effectiveWSDEnabled(), open.effectiveIPPUSBEnabled())
	}

	for _, policy := range []string{config.ScanRangePolicyBounded, config.ScanRangePolicyLocked} {
		a := cappedAgent(t, policy, "192.168.1.0/24")
		a.applyRemoteConfig(enable)
		if a.effectiveWSDEnabled() {
			t.Errorf("%s: a cloud ws_discovery_enabled=true turned WS-Discovery on", policy)
		}
		if a.effectiveIPPUSBEnabled() {
			t.Errorf("%s: a cloud ipp_usb_enabled=true turned the IPP-over-USB connector on", policy)
		}

		a.cfg.Discovery.WSDiscoveryEnabled = true
		a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/25"}, Discovery: &client.RemoteDiscovery{WSDiscoveryEnabled: &no}})
		if a.effectiveWSDEnabled() {
			t.Errorf("%s: a cloud ws_discovery_enabled=false no longer disables WS-Discovery", policy)
		}
	}
}

func TestBoundedPolicyNeverPollsAndPrunesADeviceOutsideTheNarrowedScope(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyBounded, "192.168.1.0/24")
	recorder := newDialRecorder(a)
	inside := addScopeTestDevice(a, "CAP-IN", "192.168.1.20")
	outside := addScopeTestDevice(a, "CAP-OUT", "10.1.1.5")

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"10.0.0.0/8", "192.168.1.0/25"}})

	pollEveryTier(a, []*device{inside, outside})
	if got := recorder.count("10.1.1.5"); got != 0 {
		t.Fatalf("the printer outside the scope received %d SNMP sessions", got)
	}
	if recorder.count("192.168.1.20") == 0 {
		t.Fatal("the in-scope printer was never polled; the fixture proves nothing")
	}
	if serials := counterSerials(t, a); !slices.Equal(serials, []string{"CAP-IN"}) {
		t.Fatalf("counter readings uploaded for %v, want only CAP-IN", serials)
	}
	var left []string
	for _, d := range a.snapshotDevices() {
		left = append(left, d.serial)
	}
	if !slices.Equal(left, []string{"CAP-IN"}) {
		t.Fatalf("registry after the scope change = %v, want only CAP-IN (the other printer is pruned)", left)
	}
	if got := numberField(heartbeatFields(t, a), "out_of_scope_devices"); got != 1 {
		t.Fatalf("out_of_scope_devices = %d, want 1", got)
	}
}

func TestLockedPolicyWithWorkAssignmentPollsOnlyWhatBothScopesCover(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyLocked, "192.168.1.0/24")
	recorder := newDialRecorder(a)
	both := addScopeTestDevice(a, "LOCK-BOTH", "192.168.1.20")
	workOnly := addScopeTestDevice(a, "LOCK-WORK-ONLY", "10.0.0.20")
	buckets := make([]int, 256)
	for i := range buckets {
		buckets[i] = i
	}

	a.applyRemoteConfig(managedConfig(1, buckets, "192.168.1.0/24", "10.0.0.0/24"))

	pollEveryTier(a, []*device{both, workOnly})
	if recorder.count("192.168.1.20") == 0 {
		t.Fatal("the printer inside both scopes was never polled; a locked node must keep collecting inside its local allowance")
	}
	if got := recorder.count("10.0.0.20"); got != 0 {
		t.Fatalf("the printer only the cloud work scope covers received %d SNMP sessions", got)
	}
}

func TestAllRejectedCloudListFallsBackToTheLocalScopeAndPrunes(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyOpen, "192.168.1.0/24")
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"10.0.0.0/24"}})
	addScopeTestDevice(a, "ALL-REJECTED-OLD", "10.0.0.5")
	if got := a.effectiveCIDRs(); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Fatalf("fixture scope = %v, want the cloud list", got)
	}

	if !a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"8.8.8.0/24"}}) {
		t.Fatal("replacing the scope with a list that is rejected entirely must request a sweep")
	}

	if got := remoteList(a); got == nil || len(got) != 0 {
		t.Fatalf("cloud list in use = %#v, want an explicit empty list", got)
	}
	if got := a.effectiveCIDRs(); !slices.Equal(got, []string{"192.168.1.0/24"}) {
		t.Fatalf("effectiveCIDRs() = %v, want the local cfg.CIDRs list", got)
	}
	plan := a.planDiscoveryWindow(a.effectiveCIDRs())
	if len(plan.hosts) == 0 {
		t.Fatal("the next sweep plans no host at all; the local scope must still be swept")
	}
	for _, host := range plan.hosts {
		if strings.HasPrefix(host, "10.0.0.") {
			t.Fatalf("the next sweep plans %s from the removed cloud range", host)
		}
	}
	if devices := a.snapshotDevices(); len(devices) != 0 {
		t.Fatalf("the printer at 10.0.0.5 is still registered after its range was dropped: %d devices", len(devices))
	}
	if got, want := rejectedCIDRsOf(t, a), []string{"8.8.8.0/24"}; !slices.Equal(got, want) {
		t.Fatalf("rejected_cidrs = %v, want %v", got, want)
	}
}

func TestOnlyUnparseableCloudListKeepsTheLastKnownGoodList(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyOpen, "192.168.1.0/24")
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"10.0.0.0/24"}})

	if a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"not-a-cidr", "also bad"}}) {
		t.Fatal("a list of garbage must not request a sweep")
	}
	if got := remoteList(a); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Fatalf("cloud list in use = %v, want the last known good 10.0.0.0/24", got)
	}

	if !a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"not-a-cidr", "8.8.8.0/24"}}) {
		t.Fatal("a list with one parseable but refused entry must change the scope")
	}
	if got := remoteList(a); got == nil || len(got) != 0 {
		t.Fatalf("cloud list in use = %#v, want an explicit empty list", got)
	}
}

func TestFirstCloudListPrunesDevicesRestoredFromTheLocalFallback(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyOpen, "192.168.1.0/24")
	addScopeTestDevice(a, "FALLBACK-LOW", "192.168.1.20")
	addScopeTestDevice(a, "FALLBACK-HIGH", "192.168.1.200")
	if remoteList(a) != nil {
		t.Fatal("fixture: no cloud list may be known yet")
	}

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/25"}})

	var left []string
	for _, d := range a.snapshotDevices() {
		left = append(left, d.serial)
	}
	if !slices.Equal(left, []string{"FALLBACK-LOW"}) {
		t.Fatalf("registry = %v, want only FALLBACK-LOW after the first cloud list narrowed the scope", left)
	}
}

func TestNormalizeRemoteCIDRsAppliesTheCloudRule(t *testing.T) {
	accepted, rejected, unparsed := normalizeRemoteCIDRs([]string{
		" 10.1.2.9/24 ", "10.1.2.0/24",
		"::ffff:10.9.9.7",
		"100.64.1.0/24", "fd00:1::/112",
		"::ffff:8.8.8.8", "8.8.8.0/24",
		"100.100.100.200", "169.254.169.254",
		"127.0.0.1", "fe80::1", "10.0.0.0/8", "fd00:1::/64",
		"fe80::1%eth0", "", "not-a-cidr", "10.0.0.0/33",
	})
	wantAccepted := []string{"10.1.2.0/24", "10.9.9.7", "100.64.1.0/24", "fd00:1::/112"}
	if !slices.Equal(accepted, wantAccepted) {
		t.Fatalf("accepted = %v, want %v", accepted, wantAccepted)
	}
	wantRejected := []string{"8.8.8.8", "8.8.8.0/24", "100.100.100.200", "169.254.169.254", "127.0.0.1", "fe80::1", "10.0.0.0/8", "fd00:1::/64"}
	if !slices.Equal(rejected, wantRejected) {
		t.Fatalf("rejected = %v, want %v", rejected, wantRejected)
	}
	if unparsed != 4 {
		t.Fatalf("unparsed = %d, want 4", unparsed)
	}

	accepted, rejected, unparsed = normalizeRemoteCIDRs(nil)
	if accepted != nil || rejected != nil || unparsed != 0 {
		t.Fatalf("empty list = %v, %v, %d", accepted, rejected, unparsed)
	}
}

func TestNormalizeRemoteCIDRsBoundsTheReportedList(t *testing.T) {
	var cloud []string
	for i := 0; i < 200; i++ {
		cloud = append(cloud, fmt.Sprintf("8.%d.%d.0/24", i/100, i%100))
	}
	_, rejected, _ := normalizeRemoteCIDRs(cloud)
	if len(rejected) != proto.MaxPostureRejectedCIDRs {
		t.Fatalf("reported %d rejected entries, want %d", len(rejected), proto.MaxPostureRejectedCIDRs)
	}
	if got := appendReportedCIDR(nil, strings.Repeat("a", proto.MaxPostureCIDRBytes+1)); len(got) != 0 {
		t.Fatalf("an entry over %d bytes was reported: %v", proto.MaxPostureCIDRBytes, got)
	}
	if got := appendReportedCIDR([]string{"8.8.8.0/24"}, "8.8.8.0/24"); len(got) != 1 {
		t.Fatalf("a duplicate entry was reported twice: %v", got)
	}
}

func TestCapRemoteCIDRs(t *testing.T) {
	cloud := []string{"192.168.1.0/25", "192.168.1.77", "192.168.0.0/16", "10.0.0.0/24", "192.168.2.7", "fd00:1::5"}
	tests := []struct {
		name       string
		policy     string
		local      []string
		wantUsed   []string
		wantCapped []string
	}{
		{name: "open uses every entry", policy: config.ScanRangePolicyOpen, local: []string{"192.168.1.0/24"},
			wantUsed: cloud},
		{name: "bounded keeps entries inside a local prefix or exact address", policy: config.ScanRangePolicyBounded,
			local:      []string{" 192.168.1.0/24 ", "192.168.2.7", "not-a-range", "fd00:1::/112"},
			wantUsed:   []string{"192.168.1.0/25", "192.168.1.77", "192.168.2.7", "fd00:1::5"},
			wantCapped: []string{"192.168.0.0/16", "10.0.0.0/24"}},
		{name: "bounded reads an IPv4-mapped local prefix as IPv4", policy: config.ScanRangePolicyBounded,
			local:      []string{"::ffff:192.168.1.0/120"},
			wantUsed:   []string{"192.168.1.0/25", "192.168.1.77"},
			wantCapped: []string{"192.168.0.0/16", "10.0.0.0/24", "192.168.2.7", "fd00:1::5"}},
		{name: "bounded without a local allowance uses nothing", policy: config.ScanRangePolicyBounded,
			wantCapped: cloud},
		{name: "locked uses nothing", policy: config.ScanRangePolicyLocked, local: []string{"192.168.0.0/16"},
			wantCapped: cloud},
		{name: "an unknown policy fails closed", policy: "wide-open", local: []string{"192.168.0.0/16"},
			wantCapped: cloud},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			used, capped := capRemoteCIDRs(cloud, tt.policy, tt.local)
			if !slices.Equal(used, tt.wantUsed) || !slices.Equal(capped, tt.wantCapped) {
				t.Fatalf("capRemoteCIDRs() = used %v capped %v, want used %v capped %v", used, capped, tt.wantUsed, tt.wantCapped)
			}
		})
	}
}

func TestScopeChangeKeepsTheIPPUSBConnector(t *testing.T) {
	a := cappedAgent(t, config.ScanRangePolicyOpen, "192.168.1.0/24")
	usb, err := printeripp.NewIPPUSBTarget("127.0.0.1", 60042, "/ipp/print", "USB-PRUNE-1", "1234&abcd")
	if err != nil {
		t.Fatalf("NewIPPUSBTarget() error = %v", err)
	}
	a.devices[deviceKey("Example", "USB-PRUNE-1")] = &device{
		serial: "USB-PRUNE-1", host: "127.0.0.1", manufacturer: "Example", model: "USB Printer",
		identitySource: discovery.IdentitySourceIPP, ippTarget: usb,
	}
	addScopeTestDevice(a, "PRUNE-NETWORK", "192.168.1.200")

	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/25"}})

	var left []string
	for _, d := range a.snapshotDevices() {
		left = append(left, d.serial)
	}
	if !slices.Equal(left, []string{"USB-PRUNE-1"}) {
		t.Fatalf("registry = %v, want only the IPP-over-USB printer", left)
	}
	if got := numberField(heartbeatFields(t, a), "out_of_scope_devices"); got != 1 {
		t.Fatalf("out_of_scope_devices = %d, want 1", got)
	}
}

func TestIgnoredCloudOptInIsNotAPolicyChange(t *testing.T) {
	yes := true
	a := cappedAgent(t, config.ScanRangePolicyBounded, "192.168.1.0/24")
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/25"}})

	if a.applyRemoteConfig(client.RemoteConfig{
		CIDRs:          []string{"192.168.1.0/25"},
		Discovery:      &client.RemoteDiscovery{WSDiscoveryEnabled: &yes},
		LocalConnector: &client.RemoteLocalConnector{IPPUSBEnabled: &yes},
	}) {
		t.Fatal("an ignored cloud opt-in requested a sweep")
	}

	a.cfg.Discovery.WSDiscoveryEnabled = true
	a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.1.0/25"}, Discovery: &client.RemoteDiscovery{WSDiscoveryEnabled: &yes}})
	if !a.effectiveWSDEnabled() {
		t.Fatal("a cloud opt-in under bounded turned off the local WS-Discovery setting")
	}
}
