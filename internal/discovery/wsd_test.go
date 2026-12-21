package discovery

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestNewWSDProbesBuildsBothValidCorrelatableDialects(t *testing.T) {
	probes, err := newWSDProbes()
	if err != nil {
		t.Fatal(err)
	}
	if len(probes) != 2 {
		t.Fatalf("newWSDProbes() returned %d probes", len(probes))
	}
	for _, probe := range probes {
		var envelope struct{}
		if err := xml.Unmarshal(probe.payload, &envelope); err != nil {
			t.Fatalf("probe is not valid XML: %v\n%s", err, probe.payload)
		}
		if !strings.HasPrefix(probe.messageID, "urn:uuid:") || len(probe.messageID) != 45 ||
			!strings.Contains(string(probe.payload), probe.messageID) ||
			!strings.Contains(string(probe.payload), probe.dialect.action("Probe")) {
			t.Fatalf("probe correlation/action is invalid: id=%q payload=%s", probe.messageID, probe.payload)
		}
	}
}

func TestWSDiscoveryBrowserAcceptsOnlyScopedSourceBoundLiteralAddresses(t *testing.T) {
	iface := &net.Interface{Index: 7, Name: "ethernet0", Flags: net.FlagUp | net.FlagMulticast}
	browser := testWSDiscoveryBrowser(iface, netip.MustParseAddr("192.168.1.5"), func(
		_ context.Context,
		_ *net.Interface,
		_ netip.Addr,
		probes []wsdProbe,
	) ([]wsdDatagram, error) {
		if len(probes) != 2 || probes[0].dialect.discoveryNamespace == probes[1].dialect.discoveryNamespace {
			t.Fatalf("expected both WS-Discovery dialects, got %+v", probes)
		}
		return []wsdDatagram{
			{payload: wsdProbeMatch(probes[0], "http://192.168.1.20:5357/device"), source: netip.MustParseAddr("192.168.1.20")},
			{payload: wsdProbeMatch(probes[0], "http://192.168.1.22:5357/device"), source: netip.MustParseAddr("192.168.1.21")},
			{payload: wsdProbeMatch(probes[1], "http://printer.local:5357/device"), source: netip.MustParseAddr("192.168.1.23")},
			{payload: wsdProbeMatch(probes[1], "http://192.168.2.24:5357/device"), source: netip.MustParseAddr("192.168.2.24")},
			{payload: wsdProbeMatchWithRelation(probes[0], "urn:uuid:stale", "http://192.168.1.25:5357/device"), source: netip.MustParseAddr("192.168.1.25")},
		}, nil
	})

	got, err := browser.Browse(context.Background(), []string{"192.168.1.0/24"}, 10)
	if err != nil {
		t.Fatalf("Browse() error = %v", err)
	}
	want := []string{"192.168.1.20"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Browse() = %v, want %v", got, want)
	}
}

func TestWSDiscoveryBrowserPreservesValidatedPartialResultsAndIPv6Zone(t *testing.T) {
	iface := &net.Interface{Index: 9, Name: "en7", Flags: net.FlagUp | net.FlagMulticast}
	calls := 0
	browser := testWSDiscoveryBrowser(iface, netip.MustParseAddr("fe80::5%en7"), func(
		_ context.Context,
		_ *net.Interface,
		_ netip.Addr,
		probes []wsdProbe,
	) ([]wsdDatagram, error) {
		calls++
		return []wsdDatagram{{
			payload: wsdProbeMatch(probes[1], "http://[fe80::20]:5357/device"),
			source:  netip.MustParseAddr("fe80::20%en7"),
		}}, errors.New("one receive failed")
	})

	got, err := browser.Browse(context.Background(), []string{"fe80::/64"}, 10)
	if err == nil || calls != 1 {
		t.Fatalf("Browse() error = %v, calls = %d", err, calls)
	}
	if !reflect.DeepEqual(got, []string{"fe80::20%en7"}) {
		t.Fatalf("Browse() discarded or de-zoned partial result: %v", got)
	}
}

func TestParseWSDProbeMatchesRejectsMalformedOrUncorrelatedXML(t *testing.T) {
	probes, err := newWSDProbes()
	if err != nil {
		t.Fatal(err)
	}
	probe := probes[0]
	valid := wsdProbeMatch(probe, "http://192.0.2.20:5357/device")
	if got, parseErr := parseWSDProbeMatches(valid, probe); parseErr != nil || len(got) != 1 {
		t.Fatalf("valid ProbeMatches = %v, %v", got, parseErr)
	}

	tests := map[string][]byte{
		"wrong relation": wsdProbeMatchWithRelation(probe, "urn:uuid:other", "http://192.0.2.20/device"),
		"directive":      []byte("<!DOCTYPE x>" + string(valid)),
		"trailing XML":   append(append([]byte(nil), valid...), []byte("<extra/>")...),
		"nested value": []byte(strings.Replace(
			string(valid), "http://192.0.2.20:5357/device", "<evil/>http://192.0.2.20:5357/device", 1)),
		"wrong action": []byte(strings.Replace(
			string(valid), probe.dialect.action("ProbeMatches"), probe.dialect.action("Hello"), 1)),
		"misplaced header": []byte(strings.Replace(strings.Replace(
			string(valid), "<s:Header>", "<x xmlns=\"urn:evil\"><s:Header>", 1),
			"</s:Header>", "</s:Header></x>", 1)),
	}
	deep := strings.Repeat("<x>", maxWSDXMLDepth+1) + strings.Repeat("</x>", maxWSDXMLDepth+1)
	tests["excess depth"] = []byte(strings.Replace(string(valid), "<d:ProbeMatch>", "<d:ProbeMatch>"+deep, 1))

	for name, payload := range tests {
		t.Run(name, func(t *testing.T) {
			if _, parseErr := parseWSDProbeMatches(payload, probe); parseErr == nil {
				t.Fatal("malformed/unrelated WS-Discovery response was accepted")
			}
		})
	}
}

func TestValidatedWSDSourceRejectsUnsafeXAddrForms(t *testing.T) {
	prefixes, err := prefixesForScope([]string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	source := netip.MustParseAddr("192.0.2.20")
	for _, candidate := range []string{
		"http://printer.local/device",
		"ftp://192.0.2.20/device",
		"http://user@192.0.2.20/device",
		"http://192.0.2.20:bad/device",
		"http://192.0.2.20/device?redirect=http://127.0.0.1",
		"http://192.0.2.21/device",
	} {
		if got := validatedWSDSource([]string{candidate}, source, prefixes); got != "" {
			t.Fatalf("validatedWSDSource(%q) = %q", candidate, got)
		}
	}
	if got := validatedWSDSource([]string{"https://192.0.2.20:5358/device"}, source, prefixes); got != source.String() {
		t.Fatalf("valid literal XAddr = %q", got)
	}
}

func TestWSDiscoveryBrowserHonorsCandidateLimitAndCancellation(t *testing.T) {
	iface := &net.Interface{Index: 10, Name: "ethernet0", Flags: net.FlagUp | net.FlagMulticast}
	browser := testWSDiscoveryBrowser(iface, netip.MustParseAddr("10.0.0.5"), func(
		ctx context.Context,
		_ *net.Interface,
		_ netip.Addr,
		_ []wsdProbe,
	) ([]wsdDatagram, error) {
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := browser.Browse(ctx, []string{"10.0.0.0/24"}, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("Browse() error = %v, want cancellation", err)
	}
}

func testWSDiscoveryBrowser(
	iface *net.Interface,
	local netip.Addr,
	query wsdQueryFunc,
) *WSDiscoveryBrowser {
	return &WSDiscoveryBrowser{
		query: query,
		interfaces: func([]netip.Prefix) ([]*net.Interface, error) {
			return []*net.Interface{iface}, nil
		},
		addresses: func(*net.Interface, []netip.Prefix) ([]netip.Addr, error) {
			return []netip.Addr{local}, nil
		},
	}
}

func wsdProbeMatch(probe wsdProbe, xaddr string) []byte {
	return wsdProbeMatchWithRelation(probe, probe.messageID, xaddr)
}

func wsdProbeMatchWithRelation(probe wsdProbe, relation, xaddr string) []byte {
	return []byte(fmt.Sprintf(
		`<?xml version="1.0"?><s:Envelope xmlns:s="%s" xmlns:a="%s" xmlns:d="%s">`+
			`<s:Header><a:Action>%s</a:Action><a:RelatesTo>%s</a:RelatesTo></s:Header>`+
			`<s:Body><d:ProbeMatches><d:ProbeMatch><d:XAddrs>%s</d:XAddrs></d:ProbeMatch>`+
			`</d:ProbeMatches></s:Body></s:Envelope>`,
		soap12Namespace, probe.dialect.addressingNamespace, probe.dialect.discoveryNamespace,
		probe.dialect.action("ProbeMatches"), relation, xaddr,
	))
}

func TestWSDProbeMatchParserEnvelopeChildren(t *testing.T) {
	parser := &wsdProbeMatchParser{depth: 2}
	if err := parser.startEnvelopeChild("Body"); err != nil {
		t.Fatal(err)
	}
	if err := parser.startEnvelopeChild("Header"); err == nil {
		t.Fatal("header after body was accepted")
	}
	if err := parser.startEnvelopeChild("Body"); err == nil {
		t.Fatal("second body was accepted")
	}
	if err := parser.startEnvelopeChild("Fault"); err != nil {
		t.Fatalf("unknown envelope child = %v, want ignored", err)
	}
}

func TestWSDProbeMatchParserCorrelation(t *testing.T) {
	probes, err := newWSDProbes()
	if err != nil {
		t.Fatal(err)
	}
	probe := probes[0]
	parser := &wsdProbeMatchParser{action: probe.dialect.action("ProbeMatches"), relatesTo: probe.messageID}
	if !parser.answers(probe) {
		t.Fatal("matching action and relation rejected")
	}
	if parser.answers(probes[1]) {
		t.Fatal("other probe accepted")
	}
	parser.relatesTo = ""
	if parser.answers(probe) {
		t.Fatal("missing relation accepted")
	}
}

func TestWSDProbeMatchParserAddressingOnlyInHeader(t *testing.T) {
	parser := &wsdProbeMatchParser{depth: 4, headerDepth: 2}
	if err := parser.startAddressingElement("Action"); err != nil || parser.capture != wsdCaptureNone {
		t.Fatalf("action outside header captured: %v, %v", err, parser.capture)
	}
	parser.depth = 3
	if err := parser.startAddressingElement("Action"); err != nil || parser.capture != wsdCaptureAction {
		t.Fatalf("header action not captured: %v, %v", err, parser.capture)
	}
	if err := parser.startAddressingElement("RelatesTo"); err == nil {
		t.Fatal("relation inside a capture was accepted")
	}
}

func TestWSDProbeMatchParserRejectsLateProcessingInstruction(t *testing.T) {
	parser := &wsdProbeMatchParser{}
	if err := parser.token(xml.ProcInst{Target: "xml"}); err != nil {
		t.Fatalf("leading XML declaration = %v", err)
	}
	if err := parser.token(xml.ProcInst{Target: "xml"}); err == nil {
		t.Fatal("second XML declaration was accepted")
	}
}
