package cloudtransport

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestResumedConnectionsStillCheckPins(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	host := mustHost(t, server.URL)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	transport := New(Options{PinnedHost: host, SPKIPins: []string{pinOf(server.Certificate())}})
	transport.TLSClientConfig.RootCAs = roots
	pinChecks := 0
	pinned := transport.TLSClientConfig.VerifyConnection
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		pinChecks++
		return pinned(state)
	}
	client := &http.Client{Transport: transport}
	get := func() (*http.Response, error) {
		transport.CloseIdleConnections()
		response, err := client.Get(server.URL)
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
		}
		return response, err
	}

	first, err := get()
	if err != nil || first.TLS.DidResume {
		t.Fatalf("first request resumed=%v err=%v", first != nil && first.TLS.DidResume, err)
	}
	second, err := get()
	if err != nil || !second.TLS.DidResume {
		t.Fatalf("second request must resume the session: err=%v", err)
	}
	if pinChecks != 2 {
		t.Fatalf("pin checks=%d want one per connection, resumed included", pinChecks)
	}

	other := testCertificate(t, host)
	transport.TLSClientConfig.VerifyConnection = New(Options{PinnedHost: host, SPKIPins: []string{pinOf(other)}}).TLSClientConfig.VerifyConnection
	if _, err := get(); err == nil {
		t.Fatal("a resumed connection skipped the pin check")
	}
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Hostname()
}
