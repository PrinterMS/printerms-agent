package cloudtransport

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ADR-0098
var ErrSPKIPinMismatch = errors.New("server certificate chain matches no server_spki_sha256 pin (strict_tls)")

// ADR-0098
var errInvalidProxyURL = errors.New("proxy_url is not a valid absolute proxy URL")

type Options struct {
	ProxyURL   string
	StrictTLS  bool
	PinnedHost string
	SPKIPins   []string
}

const sessionCacheSize = 8

// ADR-0098
func New(options Options) *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 proxyFunc(options.ProxyURL, options.StrictTLS),
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(sessionCacheSize)},
	}
	if len(options.SPKIPins) > 0 {
		transport.TLSClientConfig.VerifyConnection = newPinSet(options.PinnedHost, options.SPKIPins).verify
	}
	return transport
}

// ADR-0098
func proxyFunc(raw string, strictTLS bool) func(*http.Request) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if strictTLS {
			return nil
		}
		return http.ProxyFromEnvironment
	}
	parsed, err := url.Parse(raw)
	if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" {
		return func(*http.Request) (*url.URL, error) { return nil, errInvalidProxyURL }
	}
	return http.ProxyURL(parsed)
}

type pinSet struct {
	serverName string
	digests    map[[sha256.Size]byte]struct{}
}

// ADR-0098
func newPinSet(host string, pins []string) pinSet {
	set := pinSet{serverName: tlsServerName(host), digests: make(map[[sha256.Size]byte]struct{}, len(pins))}
	for _, pin := range pins {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pin))
		if err != nil || len(decoded) != sha256.Size {
			continue
		}
		set.digests[[sha256.Size]byte(decoded)] = struct{}{}
	}
	return set
}

// ADR-0098
func (set pinSet) verify(state tls.ConnectionState) error {
	if !strings.EqualFold(state.ServerName, set.serverName) {
		return nil
	}
	for _, chain := range state.VerifiedChains {
		for _, certificate := range chain {
			if _, pinned := set.digests[sha256.Sum256(certificate.RawSubjectPublicKeyInfo)]; pinned {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: %s", ErrSPKIPinMismatch, set.serverName)
}

// ADR-0098
func tlsServerName(host string) string {
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return strings.ToLower(strings.TrimRight(host, "."))
}
