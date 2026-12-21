package cloudtransport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testCertificate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{name},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func pinOf(certificate *x509.Certificate) string {
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(digest[:])
}

func sameFunc(got, want func(*http.Request) (*url.URL, error)) bool {
	return got != nil && reflect.ValueOf(got).Pointer() == reflect.ValueOf(want).Pointer()
}

func TestNewIsADedicatedTLS12TransportWithTheEnvironmentProxy(t *testing.T) {
	transport := New(Options{})
	if http.RoundTripper(transport) == http.DefaultTransport {
		t.Fatal("New returned http.DefaultTransport")
	}
	if !sameFunc(transport.Proxy, http.ProxyFromEnvironment) {
		t.Fatal("a transport without ProxyURL and StrictTLS does not use http.ProxyFromEnvironment")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("TLS config = %+v, want TLS 1.2 minimum", transport.TLSClientConfig)
	}
	if transport.TLSClientConfig.VerifyConnection != nil {
		t.Fatal("a transport without pins installs a VerifyConnection hook")
	}
	if transport.DialContext == nil || !transport.ForceAttemptHTTP2 {
		t.Fatal("transport lost the dialer or HTTP/2 defaults")
	}
	if New(Options{}) == transport {
		t.Fatal("New shares one transport between callers")
	}
}

func TestStrictTLSIgnoresTheProxyEnvironment(t *testing.T) {
	for _, raw := range []string{"", "  "} {
		if transport := New(Options{ProxyURL: raw, StrictTLS: true}); transport.Proxy != nil {
			t.Fatalf("strict_tls without proxy_url (%q) has a proxy function; want a direct connection", raw)
		}
	}
	if transport := New(Options{StrictTLS: true, PinnedHost: "api.printerms.com", SPKIPins: []string{"pin"}}); transport.Proxy != nil {
		t.Fatal("strict_tls with pins has a proxy function without proxy_url")
	}
	if transport := New(Options{ProxyURL: " "}); !sameFunc(transport.Proxy, http.ProxyFromEnvironment) {
		t.Fatal("a blank proxy_url without strict_tls does not fall back to the proxy environment")
	}
}

func TestProxyURLWinsInEveryModeAndAnInvalidOneFailsClosed(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, "https://api.printerms.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, strict := range []bool{false, true} {
		transport := New(Options{ProxyURL: " http://user:secret@proxy.example:3128 ", StrictTLS: strict})
		if sameFunc(transport.Proxy, http.ProxyFromEnvironment) {
			t.Fatalf("strict=%v: an explicit proxy_url still uses the proxy environment", strict)
		}
		proxied, err := transport.Proxy(request)
		if err != nil || proxied == nil || proxied.Host != "proxy.example:3128" || proxied.User.Username() != "user" {
			t.Fatalf("strict=%v: Proxy() = %v, %v", strict, proxied, err)
		}

		for _, raw := range []string{"proxy.example:3128", "http://", "http://user:secret@", "://user:secret@bad", "%zz", "/relative"} {
			got, err := New(Options{ProxyURL: raw, StrictTLS: strict}).Proxy(request)
			if !errors.Is(err, errInvalidProxyURL) || got != nil {
				t.Fatalf("strict=%v: Proxy() for %q = %v, %v; want errInvalidProxyURL (never a direct connection)", strict, raw, got, err)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatalf("invalid proxy error echoes the credentials: %v", err)
			}
		}
	}
}

func TestPinsAcceptOnlyAVerifiedChainKey(t *testing.T) {
	leaf := testCertificate(t, "api.printerms.com")
	pinned := testCertificate(t, "pinned.printerms.com")
	verify := New(Options{PinnedHost: "api.printerms.com", SPKIPins: []string{pinOf(pinned)}}).TLSClientConfig.VerifyConnection

	if err := verify(tls.ConnectionState{ServerName: "api.printerms.com", VerifiedChains: [][]*x509.Certificate{{leaf, pinned}}}); err != nil {
		t.Fatalf("pinned key in the verified chain refused: %v", err)
	}
	appended := tls.ConnectionState{
		ServerName:       "api.printerms.com",
		PeerCertificates: []*x509.Certificate{leaf, pinned},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}
	if err := verify(appended); !errors.Is(err, ErrSPKIPinMismatch) {
		t.Fatalf("a pinned certificate outside the verified chain = %v, want ErrSPKIPinMismatch", err)
	}
	if err := verify(tls.ConnectionState{ServerName: "api.printerms.com"}); !errors.Is(err, ErrSPKIPinMismatch) {
		t.Fatalf("no verified chain = %v, want ErrSPKIPinMismatch", err)
	}
}

func TestPinsApplyOnlyToTheServerHostName(t *testing.T) {
	leaf := testCertificate(t, "api.printerms.com")
	other := testCertificate(t, "other.printerms.com")
	chain := [][]*x509.Certificate{{leaf}}

	for _, host := range []string{"api.printerms.com", "API.PrinterMS.com", "api.printerms.com.", "Api.Printerms.Com"} {
		verify := New(Options{PinnedHost: host, SPKIPins: []string{pinOf(other)}}).TLSClientConfig.VerifyConnection
		if err := verify(tls.ConnectionState{ServerName: "api.printerms.com", VerifiedChains: chain}); !errors.Is(err, ErrSPKIPinMismatch) {
			t.Fatalf("pinned host %q not enforced for server name api.printerms.com: %v", host, err)
		}
		if err := verify(tls.ConnectionState{ServerName: "updates.printerms.com", VerifiedChains: chain}); err != nil {
			t.Fatalf("pinned host %q also pinned the artifact host: %v", host, err)
		}
	}
}

func TestPinsOnAnIPLiteralServerApplyToIPLiteralConnections(t *testing.T) {
	leaf := testCertificate(t, "localhost")
	other := testCertificate(t, "other")
	for _, host := range []string{"127.0.0.1", "::1", "[::1]"} {
		verify := New(Options{PinnedHost: host, SPKIPins: []string{pinOf(other)}}).TLSClientConfig.VerifyConnection
		if err := verify(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}); !errors.Is(err, ErrSPKIPinMismatch) {
			t.Fatalf("IP-literal server %q not pinned: %v", host, err)
		}
		if err := verify(tls.ConnectionState{ServerName: "updates.printerms.com", VerifiedChains: [][]*x509.Certificate{{leaf}}}); err != nil {
			t.Fatalf("IP-literal server %q pinned a DNS host: %v", host, err)
		}
	}
}

func TestMalformedPinsNeverDisablePinning(t *testing.T) {
	leaf := testCertificate(t, "api.printerms.com")
	verify := New(Options{
		PinnedHost: "api.printerms.com",
		SPKIPins:   []string{"not-base64!", base64.StdEncoding.EncodeToString([]byte("short"))},
	}).TLSClientConfig.VerifyConnection
	if verify == nil {
		t.Fatal("a non-empty pin list without a valid pin switched pinning off")
	}
	if err := verify(tls.ConnectionState{ServerName: "api.printerms.com", VerifiedChains: [][]*x509.Certificate{{leaf}}}); !errors.Is(err, ErrSPKIPinMismatch) {
		t.Fatalf("malformed pins = %v, want the server host refused", err)
	}

	padded := New(Options{PinnedHost: "api.printerms.com", SPKIPins: []string{"  " + pinOf(leaf) + "\n"}}).TLSClientConfig.VerifyConnection
	if err := padded(tls.ConnectionState{ServerName: "api.printerms.com", VerifiedChains: [][]*x509.Certificate{{leaf}}}); err != nil {
		t.Fatalf("a pin with surrounding white space did not match: %v", err)
	}
}
