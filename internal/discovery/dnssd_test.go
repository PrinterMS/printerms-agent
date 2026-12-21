package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	mdns "github.com/hashicorp/mdns"
)

func TestMDNSBrowserAcceptsOnlyScopedStandardIPPServices(t *testing.T) {
	iface := &net.Interface{Index: 7, Name: "ethernet0", Flags: net.FlagUp | net.FlagMulticast}
	entries := map[string][]*mdns.ServiceEntry{
		"_ipp._tcp": {{
			Name: "Office Printer._ipp._tcp.local.", Host: "PRINTER-ONE.local.",
			AddrV4: net.ParseIP("192.168.1.20"), Port: 631,
			InfoFields: []string{"txtvers=1", "rp=ipp/main", "RP=ignored-duplicate"},
		}},
		"_ipps._tcp": {{
			Name: "Secure Printer._ipps._tcp.local.", Host: "printer-two.local.",
			AddrV4: net.ParseIP("192.168.1.21"), Port: 631,
			InfoFields: []string{"rp=ipp/secure"},
		}},
	}
	browser := testMDNSBrowser(iface, func(
		_ context.Context,
		service string,
		_ *net.Interface,
		results chan<- *mdns.ServiceEntry,
	) error {
		for _, entry := range entries[service] {
			results <- entry
		}
		return nil
	})

	targets, err := browser.Browse(context.Background(), []string{"192.168.1.0/24"}, 10)
	if err != nil {
		t.Fatalf("Browse() error = %v", err)
	}
	want := []printeripp.Target{
		{Host: "192.168.1.20", ResourcePath: "/ipp/main"},
		{Host: "192.168.1.21", ResourcePath: "/ipp/secure", ServerName: "printer-two.local", Secure: true},
	}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("Browse() targets = %+v, want %+v", targets, want)
	}
}

func TestMDNSBrowserRejectsUntrustedRoutingFields(t *testing.T) {
	iface := &net.Interface{Index: 8, Name: "ethernet0", Flags: net.FlagUp | net.FlagMulticast}
	entries := []*mdns.ServiceEntry{
		{Name: "Wrong Service._http._tcp.local.", Host: "wrong.local.", AddrV4: net.ParseIP("192.168.1.10"), Port: 631},
		{Name: "Outside Scope._ipp._tcp.local.", Host: "outside.local.", AddrV4: net.ParseIP("192.168.2.10"), Port: 631},
		{Name: "Cross Protocol._ipp._tcp.local.", Host: "cross.local.", AddrV4: net.ParseIP("192.168.1.11"), Port: 9100},
		{Name: "Loopback._ipp._tcp.local.", Host: "loop.local.", AddrV4: net.ParseIP("127.0.0.1"), Port: 631},
		{Name: "Traversal._ipp._tcp.local.", Host: "traversal.local.", AddrV4: net.ParseIP("192.168.1.12"), Port: 631, InfoFields: []string{"rp=../admin"}},
		{Name: "Valid._ipp._tcp.local.", Host: "valid.local.", AddrV4: net.ParseIP("192.168.1.13"), Port: 631, InfoFields: []string{"rp=ipp/print"}},
	}
	browser := testMDNSBrowser(iface, func(
		_ context.Context,
		service string,
		_ *net.Interface,
		results chan<- *mdns.ServiceEntry,
	) error {
		if service == "_ipp._tcp" {
			for _, entry := range entries {
				results <- entry
			}
		}
		return nil
	})

	targets, err := browser.Browse(context.Background(), []string{"192.168.1.0/24"}, 10)
	if err != nil {
		t.Fatalf("Browse() error = %v", err)
	}
	want := []printeripp.Target{{
		Host: "192.168.1.13", ResourcePath: "/ipp/print",
	}}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("Browse() targets = %+v, want only the valid candidate", targets)
	}
}

func TestMDNSBrowserQualifiesIPv6LinkLocalAddressWithInterface(t *testing.T) {
	iface := &net.Interface{Index: 9, Name: "en7", Flags: net.FlagUp | net.FlagMulticast}
	browser := testMDNSBrowser(iface, func(
		_ context.Context,
		service string,
		_ *net.Interface,
		results chan<- *mdns.ServiceEntry,
	) error {
		if service == "_ipp._tcp" {
			results <- &mdns.ServiceEntry{
				Name: "IPv6 Printer._ipp._tcp.local.", Host: "ipv6-printer.local.", Port: 631,
				AddrV6IPAddr: &net.IPAddr{IP: net.ParseIP("fe80::1234")},
			}
		}
		return nil
	})

	targets, err := browser.Browse(context.Background(), []string{"fe80::/64"}, 10)
	if err != nil {
		t.Fatalf("Browse() error = %v", err)
	}
	if len(targets) != 1 || targets[0].Host != "fe80::1234%en7" {
		t.Fatalf("Browse() IPv6 targets = %+v", targets)
	}
}

func TestMDNSBrowserReturnsValidatedResultsWhenOneQueryFails(t *testing.T) {
	iface := &net.Interface{Index: 10, Name: "ethernet0", Flags: net.FlagUp | net.FlagMulticast}
	wantErr := errors.New("IPv4 multicast unavailable")
	browser := testMDNSBrowser(iface, func(
		_ context.Context,
		service string,
		_ *net.Interface,
		results chan<- *mdns.ServiceEntry,
	) error {
		if service == "_ipp._tcp" {
			return wantErr
		}
		results <- &mdns.ServiceEntry{
			Name: "Secure._ipps._tcp.local.", Host: "secure.local.",
			AddrV4: net.ParseIP("10.0.0.20"), Port: 631,
		}
		return nil
	})

	targets, err := browser.Browse(context.Background(), []string{"10.0.0.0/24"}, 10)
	if !errors.Is(err, wantErr) {
		t.Fatalf("Browse() error = %v, want partial query error", err)
	}
	if len(targets) != 1 || !targets[0].Secure {
		t.Fatalf("Browse() discarded valid partial result: %+v", targets)
	}
}

func TestMDNSBrowserCancellationStopsQuery(t *testing.T) {
	iface := &net.Interface{Index: 11, Name: "ethernet0", Flags: net.FlagUp | net.FlagMulticast}
	browser := testMDNSBrowser(iface, func(
		ctx context.Context,
		_ string,
		_ *net.Interface,
		_ chan<- *mdns.ServiceEntry,
	) error {
		<-ctx.Done()
		return ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	started := time.Now()
	_, err := browser.Browse(ctx, []string{"10.0.0.0/24"}, 10)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Browse() error = %v, want context cancellation", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("Browse() cancellation took %s", elapsed)
	}
}

func TestInterfaceOverlapAndVirtualInterfaceFiltering(t *testing.T) {
	prefixes, err := prefixesForScope([]string{"192.168.50.0/24", "fd00:50::/64"})
	if err != nil {
		t.Fatalf("prefixesForScope() error = %v", err)
	}
	if !interfaceOverlapsScope([]net.Addr{testAddr("192.168.50.4/24")}, prefixes) {
		t.Fatal("IPv4 interface in scope was rejected")
	}
	if !interfaceOverlapsScope([]net.Addr{testAddr("fd00:50::4%en0/64")}, prefixes) {
		t.Fatal("zoned IPv6 interface in scope was rejected")
	}
	if interfaceOverlapsScope([]net.Addr{testAddr("10.0.0.4/24")}, prefixes) {
		t.Fatal("out-of-scope interface was accepted")
	}
	for _, name := range []string{"docker0", "utun3", "veth123", "tailscale0"} {
		if !isVirtualInterface(name) {
			t.Fatalf("isVirtualInterface(%q) = false", name)
		}
	}
}

func testMDNSBrowser(iface *net.Interface, query mdnsQueryFunc) *MDNSBrowser {
	return &MDNSBrowser{
		query: query,
		interfaces: func([]netip.Prefix) ([]*net.Interface, error) {
			return []*net.Interface{iface}, nil
		},
	}
}

type testAddr string

func (address testAddr) Network() string { return "test" }
func (address testAddr) String() string  { return string(address) }
