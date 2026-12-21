package client

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/cloudtransport"
)

func TestRefusedRedirectNamesOnlySchemeAndHost(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://captive.example:8443/login?session=secret-session-token", http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	err := New(origin.URL, "1.0.0", WithToken("dca_live_secret")).Revoke(context.Background())
	if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("Revoke after a redirect = %v, want ErrRedirectRefused", err)
	}
	if message := err.Error(); strings.Contains(message, "secret-session-token") || strings.Contains(message, "/login") ||
		!strings.Contains(message, "https://captive.example:8443") {
		t.Fatalf("redirect error = %q, want only the target scheme and host", message)
	}
}

// ADR-0098
func TestSPKIPinsOnALoopbackIPServerURL(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(enrollOK))
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	other := newTestCertificate(t, nil, false, "other.printerms.com")

	for name, test := range map[string]struct {
		pin     string
		wantErr bool
	}{
		"matching pin":    {pin: spkiPin(server.Certificate())},
		"mismatching pin": {pin: spkiPin(other.certificate), wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := New(server.URL, "1.0.0", WithSPKIPins([]string{test.pin}))
			transportOf(t, c).TLSClientConfig.RootCAs = pool
			_, err := c.Enroll(context.Background(), "CODE", "host")
			if test.wantErr != (err != nil) {
				t.Fatalf("Enroll = %v, wantErr %v", err, test.wantErr)
			}
			if test.wantErr && !errors.Is(err, cloudtransport.ErrSPKIPinMismatch) {
				t.Fatalf("Enroll error = %v, want ErrSPKIPinMismatch", err)
			}
		})
	}
}

func TestWithSPKIPinsCopiesTheList(t *testing.T) {
	pins := []string{"a", "b"}
	c := New("https://api.printerms.com", "1.0.0", WithSPKIPins(pins))
	pins[0] = "changed"
	if c.spkiPins[0] != "a" {
		t.Fatal("WithSPKIPins kept a reference to the caller's slice")
	}
}

func TestWithHTTPClientBypassesTheTransportOptions(t *testing.T) {
	custom := &http.Client{}
	c := New("https://api.printerms.com", "1.0.0", WithHTTPClient(custom), WithProxyURL("http://proxy.example:3128"), WithSPKIPins([]string{"pin"}))
	if c.http != custom {
		t.Fatal("transport options replaced the injected HTTP client")
	}
}
