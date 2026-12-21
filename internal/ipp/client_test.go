package ipp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OpenPrinting/goipp"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

var plainEndpoint = endpoint{httpScheme: "http", ippScheme: "ipp", port: ippPort}

func decodeTestRequest(t *testing.T, request *http.Request) (goipp.Message, string) {
	t.Helper()
	body, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatalf("read request: %v", err)
	}
	var decoded goipp.Message
	if err := decoded.DecodeBytes(body); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if decoded.Code != goipp.Code(goipp.OpGetPrinterAttributes) {
		t.Fatalf("unexpected operation: %v", decoded.Code)
	}
	printerURI := ""
	for _, attribute := range decoded.Operation {
		if attribute.Name == "printer-uri" && len(attribute.Values) == 1 {
			printerURI, _ = textValue(attribute.Values[0].V)
		}
	}
	return decoded, printerURI
}

func testIPPResponse(t *testing.T, requestID uint32, attributes ...goipp.Attribute) *http.Response {
	t.Helper()
	response := goipp.NewResponse(goipp.DefaultVersion, goipp.StatusOk, requestID)
	for _, attribute := range attributes {
		response.Printer.Add(attribute)
	}
	payload, err := response.EncodeBytes()
	if err != nil {
		t.Fatalf("encode response: %v", err)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{goipp.ContentType}},
		Body:       io.NopCloser(bytes.NewReader(payload)),
	}
}

func requestedAttributes(t *testing.T, payload []byte) []string {
	t.Helper()
	var message goipp.Message
	if err := message.DecodeBytes(payload); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if message.Code != goipp.Code(goipp.OpGetPrinterAttributes) {
		t.Fatalf("unexpected operation: %v", message.Code)
	}
	var names []string
	for _, attribute := range message.Operation {
		if attribute.Name != "requested-attributes" {
			continue
		}
		for _, value := range attribute.Values {
			name, err := textValue(value.V)
			if err != nil {
				t.Fatalf("requested attribute: %v", err)
			}
			names = append(names, name)
		}
	}
	return names
}

func serialAttribute(serial string) goipp.Attribute {
	return goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String(serial))
}

func TestQueryPathPostsGetPrinterAttributesAndParsesTheResponse(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Scheme != "http" || request.URL.Host != "192.0.2.10:631" || request.URL.Path != "/ipp/print" {
			t.Fatalf("unexpected target: %s", request.URL)
		}
		if request.Header.Get("Content-Type") != goipp.ContentType || request.Header.Get("Accept") != goipp.ContentType {
			t.Fatalf("missing IPP headers: %v", request.Header)
		}
		decoded, _ := decodeTestRequest(t, request)
		return testIPPResponse(t, decoded.RequestID, serialAttribute("SER-1"),
			goipp.MakeAttribute("printer-state-reasons", goipp.TagKeyword, goipp.String("none"))), nil
	})}

	snapshot, err := queryEndpointPath(context.Background(), client, plainEndpoint, "192.0.2.10", "/ipp/print", "SER-1", profileStatus)
	if err != nil {
		t.Fatalf("queryEndpointPath() error = %v", err)
	}
	if snapshot.Serial != "SER-1" || !snapshot.ReasonsComplete {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
}

func TestIPPSPolicyUsesHTTPSAndIPPSPrinterURI(t *testing.T) {
	collector := NewCollector(map[string]string{"192.0.2.10": ""})
	target, err := collector.endpointForTarget(Target{Host: "192.0.2.10"})
	if err != nil {
		t.Fatalf("endpointForTarget() error = %v", err)
	}
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Scheme != "https" || request.URL.Host != "192.0.2.10:631" {
			t.Fatalf("IPPS HTTP target = %s", request.URL)
		}
		decoded, printerURI := decodeTestRequest(t, request)
		if printerURI != "ipps://192.0.2.10:631/ipp/print" {
			t.Fatalf("printer-uri = %q", printerURI)
		}
		return testIPPResponse(t, decoded.RequestID, serialAttribute("SER-IPPS")), nil
	})}

	snapshot, err := queryEndpointPath(
		context.Background(), client, target, "192.0.2.10", "/ipp/print", "SER-IPPS", profileIdentity,
	)
	if err != nil || snapshot.Serial != "SER-IPPS" {
		t.Fatalf("queryEndpointPath() = %+v, %v", snapshot, err)
	}
}

func TestPinnedTLSAcceptsExactSelfSignedCertificateAndRejectsWrongPin(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	fingerprint := sha256.Sum256(server.Certificate().Raw)

	trustedClient := newHTTPClient(pinnedTLSConfig(fingerprint[:]))
	response, err := trustedClient.Get(server.URL)
	if err != nil {
		t.Fatalf("exact pinned certificate rejected: %v", err)
	}
	_ = response.Body.Close()

	wrongFingerprint := sha256.Sum256([]byte("different certificate"))
	if _, err := newHTTPClient(pinnedTLSConfig(wrongFingerprint[:])).Get(server.URL); err == nil {
		t.Fatal("wrong certificate pin was accepted")
	}
	if _, err := newHTTPClient(systemTrustTLSConfig("127.0.0.1")).Get(server.URL); err == nil {
		t.Fatal("system trust accepted an untrusted self-signed certificate")
	}
}

func TestPinnedTLSRejectsExpiredCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	certificate := *server.Certificate()
	certificate.NotAfter = time.Now().Add(-time.Hour)
	fingerprint := sha256.Sum256(certificate.Raw)
	config := pinnedTLSConfig(fingerprint[:])

	err := config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{&certificate}})
	if err == nil || !strings.Contains(err.Error(), "validity") {
		t.Fatalf("VerifyConnection() error = %v, want validity rejection", err)
	}
}

func TestIPPSPolicyRejectsInvalidProgrammaticPinWithoutPlaintextFallback(t *testing.T) {
	collector := NewCollector(map[string]string{"192.0.2.10": "not-a-sha256"})
	target, err := collector.endpointForTarget(Target{Host: "192.0.2.10"})
	if err == nil {
		t.Fatalf("endpointForTarget() = %+v, want invalid pin error", target)
	}
}

func TestNewTargetCanonicalizesBoundedDNSServiceRoute(t *testing.T) {
	target, err := NewTarget("::ffff:192.0.2.25", "ipp/queue", "Printer-One.LOCAL.", true)
	if err != nil {
		t.Fatalf("NewTarget() error = %v", err)
	}
	want := Target{
		Host: "192.0.2.25", ResourcePath: "/ipp/queue", ServerName: "printer-one.local", Secure: true,
	}
	if target != want {
		t.Fatalf("NewTarget() = %+v, want %+v", target, want)
	}
}

func TestNewTargetRejectsUnsafeRoutingFields(t *testing.T) {
	tests := []struct {
		name       string
		host       string
		resource   string
		serverName string
	}{
		{name: "hostname destination", host: "printer.local"},
		{name: "query string", host: "192.0.2.25", resource: "ipp/print?admin=true"},
		{name: "path traversal", host: "192.0.2.25", resource: "../admin"},
		{name: "backslash", host: "192.0.2.25", resource: `ipp\admin`},
		{name: "control character", host: "192.0.2.25", resource: "ipp/\nadmin"},
		{name: "invalid TLS name", host: "192.0.2.25", serverName: "bad_name.local"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewTarget(test.host, test.resource, test.serverName, true); err == nil {
				t.Fatal("NewTarget() accepted unsafe routing data")
			}
		})
	}
}

func TestIPPUSBTargetIsStrictlyLoopbackAndPortBound(t *testing.T) {
	target, err := NewIPPUSBTarget("::ffff:127.0.0.1", 60042, "ipp/print", "USB-SERIAL", "0482&069d")
	if err != nil {
		t.Fatalf("NewIPPUSBTarget() error = %v", err)
	}
	want := Target{
		Host: "127.0.0.1", ResourcePath: "/ipp/print", Port: 60042, Transport: TransportIPPUSB,
		ConnectorSerial: "USB-SERIAL", ConnectorHWID: "0482&069d",
	}
	if target != want {
		t.Fatalf("NewIPPUSBTarget() = %+v, want %+v", target, want)
	}
	for _, candidate := range []Target{
		{Host: "192.0.2.10", Port: 60042, Transport: TransportIPPUSB, ConnectorSerial: "S", ConnectorHWID: "0482&069d"},
		{Host: "127.0.0.1", Port: 59999, Transport: TransportIPPUSB, ConnectorSerial: "S", ConnectorHWID: "0482&069d"},
		{Host: "127.0.0.1", Port: 60042, Transport: TransportIPPUSB, Secure: true, ConnectorSerial: "S", ConnectorHWID: "0482&069d"},
		{Host: "127.0.0.1", Port: 60042, Transport: TransportIPPUSB, ServerName: "localhost", ConnectorSerial: "S", ConnectorHWID: "0482&069d"},
		{Host: "127.0.0.1", Port: 60042, Transport: TransportIPPUSB, ConnectorSerial: "", ConnectorHWID: "0482&069d"},
		{Host: "127.0.0.1", Port: 60042, Transport: TransportIPPUSB, ConnectorSerial: "S", ConnectorHWID: "invalid"},
		{Host: "192.0.2.10", Port: 60042},
		{Host: "127.0.0.1", Transport: "other"},
	} {
		if _, err := normalizeTarget(candidate); err == nil {
			t.Fatalf("normalizeTarget(%+v) accepted an unsafe local route", candidate)
		}
	}
}

func TestIPPUSBRequestDialsLiteralLoopbackButUsesRequiredLocalhostAuthority(t *testing.T) {
	target, err := NewIPPUSBTarget("127.0.0.1", 60042, "/ipp/print", "USB-SERIAL", "0482&069d")
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(nil)
	endpoint, err := collector.endpointForTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() != "http://127.0.0.1:60042/ipp/print" || request.Host != "localhost:60042" {
			t.Fatalf("IPP-over-USB HTTP route = %s, Host = %q", request.URL, request.Host)
		}
		decoded, printerURI := decodeTestRequest(t, request)
		if printerURI != "ipp://localhost:60042/ipp/print" {
			t.Fatalf("IPP-over-USB printer-uri = %q", printerURI)
		}
		return testIPPResponse(t, decoded.RequestID, serialAttribute("USB-SERIAL")), nil
	})}

	snapshot, err := queryEndpointPath(
		context.Background(), client, endpoint, target.Host, target.ResourcePath, "USB-SERIAL", profileIdentity,
	)
	if err != nil || snapshot.Serial != "USB-SERIAL" {
		t.Fatalf("queryEndpointPath() = %+v, %v", snapshot, err)
	}
}

func TestDNSDiscoveredIPPSUsesAdvertisedTLSNameWithoutPlaintextFallback(t *testing.T) {
	collector := NewCollector(nil)
	target, err := NewTarget("192.0.2.25", "ipp/secure", "printer.local", true)
	if err != nil {
		t.Fatalf("NewTarget() error = %v", err)
	}
	endpoint, err := collector.endpointForTarget(target)
	if err != nil {
		t.Fatalf("endpointForTarget() error = %v", err)
	}
	if endpoint.httpScheme != "https" || endpoint.ippScheme != "ipps" || endpoint.tlsConfig == nil ||
		endpoint.tlsConfig.ServerName != "printer.local" {
		t.Fatalf("endpointForTarget() = %+v", endpoint)
	}
	paths := targetPaths(target)
	if len(paths) == 0 || paths[0] != "/ipp/secure" {
		t.Fatalf("targetPaths() = %v, advertised resource must be first", paths)
	}
}

func TestExplicitCertificatePinOverridesDNSAdvertisedTLSName(t *testing.T) {
	fingerprint := sha256.Sum256([]byte("reviewed printer certificate"))
	collector := NewCollector(map[string]string{"192.0.2.25": fmt.Sprintf("%x", fingerprint[:])})
	target, err := NewTarget("192.0.2.25", "ipp/secure", "spoofed.local", true)
	if err != nil {
		t.Fatalf("NewTarget() error = %v", err)
	}
	endpoint, err := collector.endpointForTarget(target)
	if err != nil {
		t.Fatalf("endpointForTarget() error = %v", err)
	}
	if endpoint.tlsConfig == nil || endpoint.tlsConfig.ServerName != "" || endpoint.tlsConfig.VerifyConnection == nil {
		t.Fatal("explicit certificate pin was not used as the complete trust policy")
	}
}

func TestQueryPathRejectsUnexpectedContentAndOversizedBody(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "wrong content type", contentType: "text/html", body: "not ipp"},
		{name: "oversized", contentType: goipp.ContentType, body: strings.Repeat("x", maxResponseSize+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{test.contentType}},
					Body:       io.NopCloser(strings.NewReader(test.body)),
				}, nil
			})}
			if _, err := queryEndpointPath(context.Background(), client, plainEndpoint, "192.0.2.10", "/", "SER-1", profileStatus); err == nil {
				t.Fatal("queryEndpointPath() accepted an invalid response")
			}
		})
	}
}

func TestQueryRequiresExpectedSerialButDiscoveryDoesNot(t *testing.T) {
	collector := NewCollector(nil)
	if _, err := collector.QueryCounterTarget(context.Background(), Target{Host: "192.0.2.10"}, ""); err == nil {
		t.Fatal("QueryCounterTarget() accepted an empty expected serial")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := collector.DiscoverTarget(ctx, Target{Host: "192.0.2.10"})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("DiscoverTarget() error = %v, want canceled after host validation", err)
	}
}

func TestIdentityRequestDoesNotAskForTelemetry(t *testing.T) {
	payload, err := encodeRequest("ipp://192.0.2.10:631/ipp/print", 7, profileIdentity)
	if err != nil {
		t.Fatalf("encodeRequest() error = %v", err)
	}
	requested := requestedAttributes(t, payload)
	for _, identityAttribute := range []string{"printer-serial-number", "printer-device-id", "printer-make-and-model", "printer-firmware-string-version"} {
		if !slices.Contains(requested, identityAttribute) {
			t.Fatalf("identity request omitted %q: %v", identityAttribute, requested)
		}
	}
	for _, telemetryAttribute := range []string{"printer-impressions-completed", "printer-supply", "printer-state-reasons"} {
		if slices.Contains(requested, telemetryAttribute) {
			t.Fatalf("identity request included telemetry attribute %q", telemetryAttribute)
		}
	}
}

func TestEachTelemetryRequestAsksOnlyForItsOwnAttributes(t *testing.T) {
	tests := []struct {
		profile requestProfile
		want    string
		reject  []string
	}{
		{profile: profileCounter, want: "printer-impressions-completed", reject: []string{"printer-supply", "printer-state"}},
		{profile: profileSupplies, want: "printer-supply", reject: []string{"printer-impressions-completed", "printer-state"}},
		{profile: profileStatus, want: "printer-state-reasons", reject: []string{"printer-impressions-completed", "printer-supply"}},
	}
	for _, test := range tests {
		payload, err := encodeRequest("ipp://192.0.2.10:631/ipp/print", 8, test.profile)
		if err != nil {
			t.Fatalf("encodeRequest(%d): %v", test.profile, err)
		}
		requested := requestedAttributes(t, payload)
		if !slices.Contains(requested, test.want) {
			t.Fatalf("profile %d omitted %q: %v", test.profile, test.want, requested)
		}
		if test.profile == profileSupplies && !slices.Contains(requested, "color-supported") {
			t.Fatalf("supplies profile omitted color-supported proof: %v", requested)
		}
		for _, name := range test.reject {
			if slices.Contains(requested, name) || (name == "printer-state" && slices.Contains(requested, "printer-state-reasons")) {
				t.Fatalf("profile %d requested unrelated %q: %v", test.profile, name, requested)
			}
		}
	}
}
