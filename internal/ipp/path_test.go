package ipp

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/OpenPrinting/goipp"
)

func redirectQueryClient(t *testing.T, address string, dials *atomic.Int32) {
	t.Helper()
	original := newQueryClient
	newQueryClient = func(*tls.Config) *http.Client {
		dialer := &net.Dialer{}
		return &http.Client{Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				return dialer.DialContext(ctx, network, address)
			},
		}}
	}
	t.Cleanup(func() { newQueryClient = original })
}

func pathServer(t *testing.T, okPath string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mu.Lock()
		paths = append(paths, request.URL.Path)
		mu.Unlock()
		if request.URL.Path != okPath {
			http.NotFound(writer, request)
			return
		}
		body, _ := io.ReadAll(request.Body)
		var decoded goipp.Message
		if err := decoded.DecodeBytes(body); err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		response := goipp.NewResponse(goipp.DefaultVersion, goipp.StatusOk, decoded.RequestID)
		response.Printer.Add(goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("SER-PATH")))
		payload, _ := response.EncodeBytes()
		writer.Header().Set("Content-Type", goipp.ContentType)
		_, _ = writer.Write(payload)
	}))
	t.Cleanup(server.Close)
	return server, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), paths...)
	}
}

func TestQueryFallsBackToNextPathAndRemembersIt(t *testing.T) {
	server, requested := pathServer(t, "/ipp/printer")
	var dials atomic.Int32
	redirectQueryClient(t, server.Listener.Addr().String(), &dials)
	collector := NewCollector(nil)
	target := Target{Host: "192.0.2.10"}

	snapshot, err := collector.DiscoverTarget(context.Background(), target)
	if err != nil || snapshot.Serial != "SER-PATH" {
		t.Fatalf("DiscoverTarget() = %+v, %v", snapshot, err)
	}
	if got := requested(); len(got) != 2 || got[0] != "/ipp/print" || got[1] != "/ipp/printer" {
		t.Fatalf("first query paths = %v, want wrong path then working path", got)
	}

	if _, err := collector.QueryCounterTarget(context.Background(), target, "SER-PATH"); err != nil {
		t.Fatalf("QueryCounterTarget() error = %v", err)
	}
	if got := requested(); len(got) != 3 || got[2] != "/ipp/printer" {
		t.Fatalf("second query paths = %v, want only the remembered path", got)
	}
}

func TestQueryStopsPathLoopOnConnectionRefused(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	var dials atomic.Int32
	redirectQueryClient(t, address, &dials)

	if _, err := NewCollector(nil).DiscoverTarget(context.Background(), Target{Host: "192.0.2.10"}); err == nil {
		t.Fatal("DiscoverTarget() succeeded against a closed port")
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dial attempts = %d, want 1", got)
	}
}

func TestOrderedPathsPutsRememberedPathFirstWithoutDuplicates(t *testing.T) {
	collector := NewCollector(nil)
	collector.rememberPath("http://192.0.2.10:631", "/ipp/printer")
	got := collector.orderedPaths("http://192.0.2.10:631", ippPaths)
	want := []string{"/ipp/printer", "/ipp/print", "/"}
	if len(got) != len(want) {
		t.Fatalf("orderedPaths() = %v, want %v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("orderedPaths() = %v, want %v", got, want)
		}
	}
	if other := collector.orderedPaths("http://192.0.2.11:631", ippPaths); other[0] != "/ipp/print" {
		t.Fatalf("unrelated authority inherited a remembered path: %v", other)
	}
}

func TestRememberPathClearsWhenFull(t *testing.T) {
	collector := NewCollector(nil)
	for index := 0; index < maxWorkingPaths; index++ {
		collector.rememberPath("http://192.0.2.1:"+strconv.Itoa(index), "/")
	}
	collector.rememberPath("http://192.0.2.200:631", "/ipp/printer")
	if size := len(collector.workingPaths); size != 1 {
		t.Fatalf("cache size after overflow = %d, want 1", size)
	}
}

func TestEndpointAuthoritySeparatesIPPUSBPorts(t *testing.T) {
	first := endpointAuthority(endpoint{httpScheme: "http", port: "60000"}, "127.0.0.1")
	second := endpointAuthority(endpoint{httpScheme: "http", port: "60001"}, "127.0.0.1")
	secure := endpointAuthority(endpoint{httpScheme: "https", port: ippPort}, "192.0.2.10")
	if first == second || secure != "https://192.0.2.10:631" {
		t.Fatalf("authorities = %q %q %q", first, second, secure)
	}
}
