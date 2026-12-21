package agentupdate

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestFailureDetailClassifiesTypedErrors(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"explicit detail wins", WithDetail(DetailHelperMissing, os.ErrPermission), DetailHelperMissing},
		{"unknown explicit detail falls through", WithDetail("bogus", os.ErrPermission), DetailAccessDenied},
		{"dns", fmt.Errorf("download: %w", &net.DNSError{Err: "no such host", Name: "agent.printerms.com"}), DetailDNS},
		{"tls unknown authority", fmt.Errorf("download: %w", x509.UnknownAuthorityError{}), DetailTLS},
		{"tls hostname", x509.HostnameError{Host: "agent.printerms.com"}, DetailTLS},
		{"timeout", fmt.Errorf("download: %w", context.DeadlineExceeded), DetailTimeout},
		{"proxy auth text", errors.New("Proxy Authentication Required"), DetailProxyAuth},
		{"proxy connect", &net.OpError{Op: "proxyconnect", Err: syscall.ECONNREFUSED}, DetailProxy},
		{"connect refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, DetailConnect},
		{"connection reset", fmt.Errorf("read: %w", syscall.ECONNRESET), DetailConnect},
		{"http 403", &HTTPStatusError{StatusCode: 403}, DetailHTTP403},
		{"http 404", &HTTPStatusError{StatusCode: 404}, DetailHTTP404},
		{"http 407", &HTTPStatusError{StatusCode: 407}, DetailProxyAuth},
		{"http 502", &HTTPStatusError{StatusCode: 502}, DetailHTTP5xx},
		{"http 418", &HTTPStatusError{StatusCode: 418}, DetailHTTPOther},
		{"redirect refused", fmt.Errorf("%w: elsewhere", errRedirectRefused), DetailRedirectRefused},
		{"size", fmt.Errorf("%w: short", errArtifactSize), DetailSize},
		{"digest", errArtifactDigest, DetailSHA256},
		{"disk full", fmt.Errorf("write: %w", syscall.ENOSPC), DetailDiskFull},
		{"permission", fmt.Errorf("open: %w", os.ErrPermission), DetailAccessDenied},
		{"unrecognized", errors.New("something else"), DetailOther},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := FailureDetail(test.err); got != test.want {
				t.Fatalf("FailureDetail() = %q, want %q", got, test.want)
			}
			if test.want != "" && !ValidFailureDetail(test.want) {
				t.Fatalf("%q is not allowlisted", test.want)
			}
		})
	}
}

func TestDownloadCandidateReportsHTTPStatusAndIntegrityDetails(t *testing.T) {
	body := []byte("signed-agent-binary")
	verified := verifiedDownloadManifest(t, body)
	for _, test := range []struct {
		name      string
		status    int
		body      []byte
		want      string
		integrity bool
	}{
		{"forbidden", http.StatusForbidden, body, DetailHTTP403, false},
		{"server error", http.StatusBadGateway, body, DetailHTTP5xx, false},
		{"wrong digest", http.StatusOK, []byte(strings.Repeat("x", len(body))), DetailSHA256, true},
		{"short body", http.StatusOK, body[:3], DetailSize, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return response(test.status, test.body, -1), nil
			})}
			_, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64", filepath.Join(t.TempDir(), "candidates"), nil)
			if got := FailureDetail(err); got != test.want || IsIntegrityError(err) != test.integrity {
				t.Fatalf("detail = %q integrity = %v, want %q %v (%v)", got, IsIntegrityError(err), test.want, test.integrity, err)
			}
		})
	}
}
