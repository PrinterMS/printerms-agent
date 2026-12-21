package discovery

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	mdns "github.com/hashicorp/mdns"
)

func TestIPPUSBBrowserAcceptsOnlyMarkedLoopbackServices(t *testing.T) {
	iface := &net.Interface{Index: 1, Name: "lo0", Flags: net.FlagUp | net.FlagLoopback}
	entries := []*mdns.ServiceEntry{
		{
			Name: "Kyocera (USB)._ipp._tcp.local.", Host: "localhost.", Port: 60042,
			AddrV4: net.ParseIP("127.0.0.1"), AddrV6: net.ParseIP("::1"),
			InfoFields: []string{"rp=ipp/print", "usb_SER=USB-SERIAL", "usb_HWID=0482&069D"},
		},
		{Name: "Network._ipp._tcp.local.", Port: 60043, AddrV4: net.ParseIP("192.168.1.20"), InfoFields: []string{"usb_SER=X", "usb_HWID=0482&069d"}},
		{Name: "No Markers._ipp._tcp.local.", Port: 60044, AddrV4: net.ParseIP("127.0.0.1")},
		{Name: "Normal Port._ipp._tcp.local.", Port: 631, AddrV4: net.ParseIP("127.0.0.1"), InfoFields: []string{"usb_SER=X", "usb_HWID=0482&069d"}},
		{Name: "Bad HWID._ipp._tcp.local.", Port: 60045, AddrV4: net.ParseIP("127.0.0.1"), InfoFields: []string{"usb_SER=X", "usb_HWID=bad"}},
		{Name: "Traversal._ipp._tcp.local.", Port: 60046, AddrV4: net.ParseIP("127.0.0.1"), InfoFields: []string{"rp=../admin", "usb_SER=X", "usb_HWID=0482&069d"}},
		{Name: "Wrong Service._http._tcp.local.", Port: 60047, AddrV4: net.ParseIP("127.0.0.1"), InfoFields: []string{"usb_SER=X", "usb_HWID=0482&069d"}},
	}
	browser := testIPPUSBBrowser(iface, func(
		_ context.Context,
		_ string,
		_ *net.Interface,
		results chan<- *mdns.ServiceEntry,
	) error {
		for _, entry := range entries {
			results <- entry
		}
		return nil
	})

	targets, err := browser.Browse(context.Background(), nil, 10)
	if err != nil {
		t.Fatalf("Browse() error = %v", err)
	}
	want := []printeripp.Target{{
		Host: "127.0.0.1", ResourcePath: "/ipp/print", Port: 60042,
		Transport: printeripp.TransportIPPUSB, ConnectorSerial: "USB-SERIAL", ConnectorHWID: "0482&069d",
	}}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("Browse() = %+v, want %+v", targets, want)
	}
}

func TestIPPUSBBrowserDeduplicatesAddressFamiliesAndPreservesPartialResults(t *testing.T) {
	interfaces := []*net.Interface{
		{Index: 1, Name: "lo0", Flags: net.FlagUp | net.FlagLoopback},
		{Index: 2, Name: "lo1", Flags: net.FlagUp | net.FlagLoopback},
	}
	wantErr := errors.New("one loopback query failed")
	browser := &IPPUSBBrowser{
		interfaces: func() ([]*net.Interface, error) { return interfaces, nil },
		query: func(
			_ context.Context,
			_ string,
			iface *net.Interface,
			results chan<- *mdns.ServiceEntry,
		) error {
			entry := &mdns.ServiceEntry{
				Name: "Printer (USB)._ipp._tcp.local.", Port: 60050,
				InfoFields: []string{"usb_SER=SER-50", "usb_HWID=1234&abcd"},
			}
			if iface.Index == 1 {
				entry.AddrV6 = net.ParseIP("::1")
				results <- entry
				return wantErr
			}
			entry.AddrV4 = net.ParseIP("127.0.0.1")
			results <- entry
			return nil
		},
	}

	targets, err := browser.Browse(context.Background(), nil, 10)
	if !errors.Is(err, wantErr) {
		t.Fatalf("Browse() error = %v", err)
	}
	if len(targets) != 1 || targets[0].Host != "127.0.0.1" {
		t.Fatalf("Browse() did not prefer one IPv4 loopback route: %+v", targets)
	}
}

func TestIPPUSBBrowserCancellationStopsBeforeQuery(t *testing.T) {
	iface := &net.Interface{Index: 1, Name: "lo0", Flags: net.FlagUp | net.FlagLoopback}
	browser := testIPPUSBBrowser(iface, func(
		context.Context,
		string,
		*net.Interface,
		chan<- *mdns.ServiceEntry,
	) error {
		t.Fatal("query ran after cancellation")
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := browser.Browse(ctx, nil, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("Browse() error = %v, want cancellation", err)
	}
}

func TestIPPUSBBrowserOrdersConnectorsThatDifferOnlyInPort(t *testing.T) {
	iface := &net.Interface{Index: 1, Name: "lo0", Flags: net.FlagUp | net.FlagLoopback}
	browser := testIPPUSBBrowser(iface, func(
		_ context.Context,
		_ string,
		_ *net.Interface,
		results chan<- *mdns.ServiceEntry,
	) error {
		for _, port := range []int{60052, 60051} {
			results <- &mdns.ServiceEntry{
				Name: "Printer (USB)._ipp._tcp.local.", Port: port, AddrV4: net.ParseIP("127.0.0.1"),
				InfoFields: []string{"usb_SER=SER-51", "usb_HWID=1234&abcd"},
			}
		}
		return nil
	})
	for range 100 {
		targets, err := browser.Browse(context.Background(), nil, 10)
		if err != nil {
			t.Fatalf("Browse() error = %v", err)
		}
		if len(targets) != 2 || targets[0].Port != 60051 || targets[1].Port != 60052 {
			t.Fatalf("Browse() = %+v, want ports 60051 then 60052", targets)
		}
	}
}

func testIPPUSBBrowser(iface *net.Interface, query mdnsQueryFunc) *IPPUSBBrowser {
	return &IPPUSBBrowser{
		query: query,
		interfaces: func() ([]*net.Interface, error) {
			return []*net.Interface{iface}, nil
		},
	}
}
