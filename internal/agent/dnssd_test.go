package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
)

type fixedIPPTargetBrowser struct {
	targets []printeripp.Target
	err     error
	calls   int
}

type fixedAddressBrowser struct {
	addresses []string
	err       error
	calls     int
}

func (browser *fixedAddressBrowser) Browse(context.Context, []string, int) ([]string, error) {
	browser.calls++
	return browser.addresses, browser.err
}

func (browser *fixedIPPTargetBrowser) Browse(
	context.Context,
	[]string,
	int,
) ([]printeripp.Target, error) {
	browser.calls++
	return browser.targets, browser.err
}

func TestDiscoverIPPTargetsHonorsNetworkPolicyControls(t *testing.T) {
	target := printeripp.Target{Host: "192.168.1.20", ResourcePath: "/ipp/print"}
	tests := []struct {
		name    string
		config  *config.Config
		wantRun bool
	}{
		{name: "enabled", config: &config.Config{}, wantRun: true},
		{name: "IPP disabled", config: &config.Config{IPP: config.IPPConfig{Disabled: true}}},
		{name: "mDNS disabled", config: &config.Config{IPP: config.IPPConfig{MDNSDisabled: true}}},
		{name: "scanless", config: &config.Config{Discovery: config.DiscoveryConfig{Scanless: true}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			browser := &fixedIPPTargetBrowser{targets: []printeripp.Target{target}}
			agent := &Agent{cfg: test.config, ippTargetBrowser: browser}

			got := agent.discoverIPPTargets(context.Background(), []string{"192.168.1.0/24"})
			if test.wantRun {
				if browser.calls != 1 || !reflect.DeepEqual(got, browser.targets) {
					t.Fatalf("discoverIPPTargets() = %+v, calls = %d", got, browser.calls)
				}
			} else if browser.calls != 0 || len(got) != 0 {
				t.Fatalf("disabled discovery returned %+v after %d calls", got, browser.calls)
			}
		})
	}
}

func TestDiscoverWSDAddressesHonorsOptInAndScanlessPolicy(t *testing.T) {
	tests := []struct {
		name    string
		config  *config.Config
		wantRun bool
	}{
		{name: "default disabled", config: &config.Config{}},
		{name: "enabled", config: &config.Config{Discovery: config.DiscoveryConfig{WSDiscoveryEnabled: true}}, wantRun: true},
		{name: "scanless overrides opt-in", config: &config.Config{Discovery: config.DiscoveryConfig{WSDiscoveryEnabled: true, Scanless: true}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			browser := &fixedAddressBrowser{addresses: []string{"192.168.1.20"}}
			agent := &Agent{cfg: test.config, wsdAddressBrowser: browser}
			got := agent.discoverWSDAddresses(context.Background(), []string{"192.168.1.0/24"})
			if test.wantRun {
				if browser.calls != 1 || !reflect.DeepEqual(got, browser.addresses) {
					t.Fatalf("discoverWSDAddresses() = %v after %d calls", got, browser.calls)
				}
			} else if browser.calls != 0 || len(got) != 0 {
				t.Fatalf("disabled WS-Discovery returned %v after %d calls", got, browser.calls)
			}
		})
	}
}

func TestDiscoverIPPUSBTargetsHonorsSeparatePermissionAndScanlessPolicy(t *testing.T) {
	target := printeripp.Target{
		Host: "127.0.0.1", Port: 60042, Transport: printeripp.TransportIPPUSB,
		ConnectorSerial: "USB-SERIAL", ConnectorHWID: "0482&069d",
	}
	tests := []struct {
		name    string
		config  *config.Config
		wantRun bool
	}{
		{name: "default disabled", config: &config.Config{}},
		{name: "enabled", config: &config.Config{LocalConnector: config.LocalConnectorConfig{IPPUSBEnabled: true}}, wantRun: true},
		{name: "IPP disabled", config: &config.Config{IPP: config.IPPConfig{Disabled: true}, LocalConnector: config.LocalConnectorConfig{IPPUSBEnabled: true}}},
		{name: "scanless overrides connector", config: &config.Config{Discovery: config.DiscoveryConfig{Scanless: true}, LocalConnector: config.LocalConnectorConfig{IPPUSBEnabled: true}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			browser := &fixedIPPTargetBrowser{targets: []printeripp.Target{target}}
			agent := &Agent{cfg: test.config, ippUSBTargetBrowser: browser}
			got := agent.discoverIPPUSBTargets(context.Background())
			if test.wantRun {
				if browser.calls != 1 || !reflect.DeepEqual(got, browser.targets) {
					t.Fatalf("discoverIPPUSBTargets() = %+v after %d calls", got, browser.calls)
				}
			} else if browser.calls != 0 || len(got) != 0 {
				t.Fatalf("disabled IPP-over-USB returned %+v after %d calls", got, browser.calls)
			}
		})
	}
}

func TestMergeDiscoveryHostsPrioritizesCandidatesWithinSharedBudget(t *testing.T) {
	got := mergeDiscoveryHosts(
		[]string{"10.0.0.3", "10.0.0.2"},
		[]string{"10.0.0.1", "10.0.0.2", "10.0.0.4"},
		3,
	)
	want := []string{"10.0.0.3", "10.0.0.2", "10.0.0.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergeDiscoveryHosts() = %v, want %v", got, want)
	}
}

func TestQueryIPPUsesRetainedServiceRouteAndReprovesSerial(t *testing.T) {
	target := printeripp.Target{
		Host: "192.168.1.20", ResourcePath: "/ipp/custom", ServerName: "printer.local", Secure: true,
	}
	device := &device{serial: "SERIAL-20", host: target.Host, ippTarget: target}
	agent := &Agent{cfg: &config.Config{}}
	collector := func(
		_ context.Context,
		gotTarget printeripp.Target,
		gotSerial string,
	) (printeripp.Snapshot, error) {
		if gotTarget != target || gotSerial != device.serial {
			t.Fatalf("target collector got target %+v, serial %q", gotTarget, gotSerial)
		}
		return printeripp.Snapshot{Serial: device.serial}, nil
	}

	snapshot, err := agent.queryIPP(context.Background(), device, collector)
	if err != nil || snapshot.Serial != device.serial {
		t.Fatalf("queryIPP() = %+v, %v", snapshot, err)
	}
}

func TestQueryIPPRejectsTargetCollectorIdentityMismatch(t *testing.T) {
	device := &device{serial: "EXPECTED", host: "192.168.1.20"}
	agent := &Agent{cfg: &config.Config{}}
	_, err := agent.queryIPP(
		context.Background(), device,
		func(context.Context, printeripp.Target, string) (printeripp.Snapshot, error) {
			return printeripp.Snapshot{Serial: "OTHER"}, nil
		},
	)
	if err == nil {
		t.Fatal("queryIPP() accepted a mismatched serial")
	}
}

func TestMergeDiscoveryIdentitiesRetainsSpecificRouteAndSNMPProof(t *testing.T) {
	direct := discovery.Identity{
		Host: "192.168.1.20", Serial: "SERIAL-20", Manufacturer: "Kyocera",
		SNMPAvailable: true, IdentitySource: discovery.IdentitySourceSNMP,
		IPPTarget: printeripp.Target{Host: "192.168.1.20"},
	}
	service := discovery.Identity{
		Host: "192.168.1.20", Serial: "SERIAL-20", Model: "ECOSYS",
		IdentitySource: discovery.IdentitySourceIPP,
		IPPTarget:      printeripp.Target{Host: "192.168.1.20", ResourcePath: "/ipp/custom"},
	}

	merged := mergeDiscoveryIdentities([]discovery.Identity{direct, service})
	if len(merged) != 1 || !merged[0].SNMPAvailable ||
		merged[0].IdentitySource != discovery.IdentitySourceSNMP ||
		merged[0].IPPTarget.ResourcePath != "/ipp/custom" || merged[0].Model != "ECOSYS" {
		t.Fatalf("mergeDiscoveryIdentities() = %+v", merged)
	}
}

func TestDiscoverIPPTargetsReturnsPartialResultsOnBrowserError(t *testing.T) {
	target := printeripp.Target{Host: "192.168.1.20"}
	browser := &fixedIPPTargetBrowser{targets: []printeripp.Target{target}, err: errors.New("one interface failed")}
	agent := &Agent{
		cfg: &config.Config{}, ippTargetBrowser: browser,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	got := agent.discoverIPPTargets(context.Background(), []string{"192.168.1.0/24"})
	if !reflect.DeepEqual(got, browser.targets) {
		t.Fatalf("discoverIPPTargets() discarded partial results: %+v", got)
	}
}
