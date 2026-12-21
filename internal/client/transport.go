package client

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/cloudtransport"
)

// ADR-0098
const requestTimeout = 30 * time.Second

// ADR-0098
var ErrRedirectRefused = errors.New("redirect refused")

// ADR-0098
func WithProxyURL(raw string) Option { return func(c *Client) { c.proxyURL = raw } }

// ADR-0098
func WithSPKIPins(pins []string) Option {
	return func(c *Client) { c.spkiPins = append([]string(nil), pins...) }
}

// ADR-0098
func newHTTPClient(baseURL, proxyURL string, pins []string) *http.Client {
	pinnedHost := ""
	if parsed, err := url.Parse(baseURL); err == nil {
		pinnedHost = parsed.Hostname()
	}
	return &http.Client{
		Timeout: requestTimeout,
		Transport: cloudtransport.New(cloudtransport.Options{
			ProxyURL: proxyURL, StrictTLS: len(pins) > 0, PinnedHost: pinnedHost, SPKIPins: pins,
		}),
		CheckRedirect: refuseRedirect,
	}
}

// ADR-0098
func refuseRedirect(request *http.Request, _ []*http.Request) error {
	return fmt.Errorf("%w to %s://%s", ErrRedirectRefused, request.URL.Scheme, request.URL.Host)
}

// ADR-0098
func withoutRedirectLocation(err error) error {
	var urlError *url.Error
	if errors.As(err, &urlError) && errors.Is(urlError.Err, ErrRedirectRefused) {
		return urlError.Err
	}
	return err
}
