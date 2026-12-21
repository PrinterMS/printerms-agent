package ipp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/OpenPrinting/goipp"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
)

const (
	requestTimeout  = 4 * time.Second
	maxResponseSize = 1 << 20
	ippPort         = "631"
	ippUSBMinPort   = 60000
	ippUSBMaxPort   = 65535
	maxWorkingPaths = 4096
)

const TransportIPPUSB = "ipp_usb"

var (
	requestID atomic.Uint32
	ippPaths  = []string{"/ipp/print", "/ipp/printer", "/"}
)

type Collector struct {
	ippsCertificatePins map[string]string

	pathMu       sync.Mutex
	workingPaths map[string]string
}

type endpoint struct {
	httpScheme    string
	ippScheme     string
	port          string
	authorityHost string
	tlsConfig     *tls.Config
}

// ADR-0101
type Target struct {
	Host            string
	ResourcePath    string
	ServerName      string
	Secure          bool
	Port            uint16
	Transport       string
	ConnectorSerial string
	ConnectorHWID   string
}

// ADR-0101
func NewTarget(host, resourcePath, serverName string, secure bool) (Target, error) {
	return normalizeTarget(Target{
		Host: host, ResourcePath: resourcePath, ServerName: serverName, Secure: secure,
	})
}

// ADR-0101
func NewIPPUSBTarget(host string, port int, resourcePath, connectorSerial, connectorHWID string) (Target, error) {
	if port < ippUSBMinPort || port > ippUSBMaxPort {
		return Target{}, fmt.Errorf("IPP-over-USB port must be between %d and %d", ippUSBMinPort, ippUSBMaxPort)
	}
	return normalizeTarget(Target{
		Host: host, ResourcePath: resourcePath, Port: uint16(port), Transport: TransportIPPUSB,
		ConnectorSerial: connectorSerial, ConnectorHWID: connectorHWID,
	})
}

func (target Target) IsIPPUSB() bool { return target.Transport == TransportIPPUSB }

func (target Target) IsZero() bool { return strings.TrimSpace(target.Host) == "" }

// ADR-0101
func NewCollector(ippsCertificatePins map[string]string) *Collector {
	return &Collector{ippsCertificatePins: maps.Clone(ippsCertificatePins)}
}

type TargetQueryFunc func(context.Context, Target, string) (Snapshot, error)

type TargetDiscoverFunc func(context.Context, Target) (Snapshot, error)

type requestProfile uint8

const (
	profileIdentity requestProfile = iota
	profileCounter
	profileSupplies
	profileStatus
)

func (collector *Collector) QueryCounterTarget(ctx context.Context, target Target, expectedSerial string) (Snapshot, error) {
	return collector.queryTelemetry(ctx, target, expectedSerial, profileCounter)
}

func (collector *Collector) QuerySuppliesTarget(ctx context.Context, target Target, expectedSerial string) (Snapshot, error) {
	return collector.queryTelemetry(ctx, target, expectedSerial, profileSupplies)
}

func (collector *Collector) QueryStatusTarget(ctx context.Context, target Target, expectedSerial string) (Snapshot, error) {
	return collector.queryTelemetry(ctx, target, expectedSerial, profileStatus)
}

func (collector *Collector) queryTelemetry(ctx context.Context, target Target, expectedSerial string, profile requestProfile) (Snapshot, error) {
	if strings.TrimSpace(expectedSerial) == "" {
		return Snapshot{}, errors.New("expected printer serial is required")
	}
	return collector.query(ctx, target, expectedSerial, profile)
}

// ADR-0101
func (collector *Collector) DiscoverTarget(ctx context.Context, target Target) (Snapshot, error) {
	return collector.query(ctx, target, "", profileIdentity)
}

func (collector *Collector) query(ctx context.Context, target Target, expectedSerial string, profile requestProfile) (Snapshot, error) {
	var snapshot Snapshot
	err := collector.exchange(ctx, target, func(ctx context.Context, client *http.Client, endpoint endpoint, path string) error {
		var err error
		snapshot, err = queryEndpointPath(ctx, client, endpoint, target.Host, path, expectedSerial, profile)
		return err
	})
	return snapshot, err
}

func (collector *Collector) exchange(ctx context.Context, target Target,
	attempt func(context.Context, *http.Client, endpoint, string) error) error {
	target, err := normalizeTarget(target)
	if err != nil {
		return err
	}
	endpoint, err := collector.endpointForTarget(target)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	client := newQueryClient(endpoint.tlsConfig)
	authority := endpointAuthority(endpoint, target.Host)
	var lastErr error
	for _, path := range collector.orderedPaths(authority, targetPaths(target)) {
		err := attempt(ctx, client, endpoint, path)
		if err == nil {
			collector.rememberPath(authority, path)
			return nil
		}
		lastErr = err
		if ctx.Err() != nil || isConnectionFailure(err) {
			break
		}
	}
	return fmt.Errorf("IPP query failed: %w", lastErr)
}

// ADR-0101
func endpointAuthority(endpoint endpoint, host string) string {
	return endpoint.httpScheme + "://" + net.JoinHostPort(host, endpoint.port)
}

func (collector *Collector) orderedPaths(authority string, candidates []string) []string {
	collector.pathMu.Lock()
	remembered, ok := collector.workingPaths[authority]
	collector.pathMu.Unlock()
	if !ok {
		return candidates
	}
	return pathsStartingWith(remembered, candidates)
}

func pathsStartingWith(first string, paths []string) []string {
	ordered := make([]string, 0, len(paths)+1)
	ordered = append(ordered, first)
	for _, path := range paths {
		if path != first {
			ordered = append(ordered, path)
		}
	}
	return ordered
}

func (collector *Collector) rememberPath(authority, path string) {
	collector.pathMu.Lock()
	defer collector.pathMu.Unlock()
	if collector.workingPaths == nil {
		collector.workingPaths = make(map[string]string)
	}
	if _, exists := collector.workingPaths[authority]; !exists && len(collector.workingPaths) >= maxWorkingPaths {
		clear(collector.workingPaths)
	}
	collector.workingPaths[authority] = path
}

func isConnectionFailure(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH)
}

func (collector *Collector) endpointForTarget(target Target) (endpoint, error) {
	if target.IsIPPUSB() {
		return endpoint{
			httpScheme: "http", ippScheme: "ipp", port: strconv.Itoa(int(target.Port)),
			authorityHost: "localhost",
		}, nil
	}
	fingerprint, explicitlySecure := collector.ippsCertificatePins[target.Host]
	secure := explicitlySecure || target.Secure
	if !secure {
		return endpoint{httpScheme: "http", ippScheme: "ipp", port: ippPort}, nil
	}
	if fingerprint == "" {
		serverName := target.ServerName
		if serverName == "" {
			serverName = target.Host
		}
		return endpoint{
			httpScheme: "https", ippScheme: "ipps", port: ippPort,
			tlsConfig: systemTrustTLSConfig(serverName),
		}, nil
	}
	decoded, err := hex.DecodeString(fingerprint)
	if err != nil || len(decoded) != sha256.Size {
		return endpoint{}, fmt.Errorf("IPPS certificate pin for %s is invalid", target.Host)
	}
	return endpoint{
		httpScheme: "https", ippScheme: "ipps", port: ippPort,
		tlsConfig: pinnedTLSConfig(decoded),
	}, nil
}

func normalizeTarget(target Target) (Target, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(target.Host))
	if err != nil {
		return Target{}, fmt.Errorf("IPP host must be an IP address: %w", err)
	}
	address = address.Unmap()
	target.Host = address.String()
	switch target.Transport {
	case "":
		if target.Port != 0 || target.ConnectorSerial != "" || target.ConnectorHWID != "" {
			return Target{}, errors.New("network IPP target cannot select an alternate port")
		}
	case TransportIPPUSB:
		target.ConnectorSerial = strings.TrimSpace(target.ConnectorSerial)
		target.ConnectorHWID = strings.ToLower(strings.TrimSpace(target.ConnectorHWID))
		if !address.IsLoopback() || target.Port < ippUSBMinPort || target.Port > ippUSBMaxPort ||
			target.Secure || strings.TrimSpace(target.ServerName) != "" ||
			len(target.ConnectorSerial) == 0 || len(target.ConnectorSerial) > 256 ||
			containsASCIIControl(target.ConnectorSerial) || !validIPPUSBHWID(target.ConnectorHWID) {
			return Target{}, errors.New("IPP-over-USB target must be plaintext loopback in the reserved connector port range")
		}
	default:
		return Target{}, errors.New("unknown IPP target transport")
	}
	target.ResourcePath, err = normalizeResourcePath(target.ResourcePath)
	if err != nil {
		return Target{}, err
	}
	target.ServerName, err = normalizeServerName(target.ServerName)
	if err != nil {
		return Target{}, err
	}
	return target, nil
}

func validIPPUSBHWID(value string) bool {
	if len(value) != 9 || value[4] != '&' {
		return false
	}
	for index, character := range value {
		if index == 4 {
			continue
		}
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func containsASCIIControl(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

func normalizeResourcePath(resource string) (string, error) {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return "", nil
	}
	if len(resource) > 1024 || strings.Contains(resource, "\\") {
		return "", errors.New("IPP resource path is invalid")
	}
	if containsASCIIControl(resource) {
		return "", errors.New("IPP resource path contains a control character")
	}
	if !strings.HasPrefix(resource, "/") {
		resource = "/" + resource
	}
	parsed, err := url.ParseRequestURI(resource)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.RawQuery != "" || parsed.ForceQuery {
		return "", errors.New("IPP resource path is invalid")
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == "." || segment == ".." {
			return "", errors.New("IPP resource path contains a traversal segment")
		}
	}
	return parsed.Path, nil
}

func normalizeServerName(name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" {
		return "", nil
	}
	if address, err := netip.ParseAddr(name); err == nil {
		return address.Unmap().String(), nil
	}
	if len(name) > 253 {
		return "", errors.New("IPPS TLS server name is too long")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("IPPS TLS server name is invalid")
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return "", errors.New("IPPS TLS server name is invalid")
			}
		}
	}
	return name, nil
}

func targetPaths(target Target) []string {
	if target.ResourcePath == "" {
		return ippPaths
	}
	return pathsStartingWith(target.ResourcePath, ippPaths)
}

var newQueryClient = newHTTPClient

func newHTTPClient(tlsConfig *tls.Config) *http.Client {
	dialer := &net.Dialer{Timeout: requestTimeout, KeepAlive: -1}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           boundary.GuardPrinterDial(dialer.DialContext),
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: requestTimeout,
		TLSClientConfig:       tlsConfig,
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("IPP redirects are not allowed")
		},
	}
}

func systemTrustTLSConfig(host string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
}

// ADR-0101
func pinnedTLSConfig(expectedFingerprint []byte) *tls.Config {
	pin := append([]byte(nil), expectedFingerprint...)
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection enforces the explicit trust policy
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("IPPS server did not present a certificate")
			}
			certificate := state.PeerCertificates[0]
			now := time.Now()
			if now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
				return errors.New("IPPS certificate is outside its validity period")
			}
			fingerprint := sha256.Sum256(certificate.Raw)
			if subtle.ConstantTimeCompare(fingerprint[:], pin) != 1 {
				return errors.New("IPPS certificate fingerprint mismatch")
			}
			return nil
		},
	}
}

func queryEndpointPath(
	ctx context.Context,
	client *http.Client,
	endpoint endpoint,
	host, path, expectedSerial string,
	profile requestProfile,
) (Snapshot, error) {
	message, err := postEndpointPath(ctx, client, endpoint, host, path, func(printerURI string, id uint32) ([]byte, error) {
		return encodeRequest(printerURI, id, profile)
	})
	if err != nil {
		return Snapshot{}, err
	}
	switch profile {
	case profileIdentity:
		return parseIdentitySnapshot(message.Printer, expectedSerial)
	case profileCounter:
		return parseCounterSnapshot(message.Printer, expectedSerial)
	case profileSupplies:
		return parseSupplySnapshot(message.Printer, expectedSerial)
	case profileStatus:
		return parseStatusSnapshot(message.Printer, expectedSerial)
	default:
		return Snapshot{}, errors.New("invalid IPP request profile")
	}
}

func postEndpointPath(
	ctx context.Context,
	client *http.Client,
	endpoint endpoint,
	host, path string,
	encode func(printerURI string, id uint32) ([]byte, error),
) (goipp.Message, error) {
	dialAuthority := net.JoinHostPort(host, endpoint.port)
	requestAuthority := dialAuthority
	if endpoint.authorityHost != "" {
		requestAuthority = net.JoinHostPort(endpoint.authorityHost, endpoint.port)
	}
	httpURL := (&url.URL{Scheme: endpoint.httpScheme, Host: dialAuthority, Path: path}).String()
	printerURI := (&url.URL{Scheme: endpoint.ippScheme, Host: requestAuthority, Path: path}).String()
	id := requestID.Add(1)
	payload, err := encode(printerURI, id)
	if err != nil {
		return goipp.Message{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, httpURL, bytes.NewReader(payload))
	if err != nil {
		return goipp.Message{}, fmt.Errorf("build IPP request: %w", err)
	}
	req.Header.Set("Content-Type", goipp.ContentType)
	req.Header.Set("Accept", goipp.ContentType)
	req.Header.Set("User-Agent", "PrinterMS-DCA")
	if endpoint.authorityHost != "" {
		req.Host = requestAuthority
	}

	resp, err := client.Do(req)
	if err != nil {
		return goipp.Message{}, fmt.Errorf("post %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return goipp.Message{}, fmt.Errorf("%s returned HTTP %d", path, resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, goipp.ContentType) {
		return goipp.Message{}, fmt.Errorf("%s returned a non-IPP content type", path)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return goipp.Message{}, fmt.Errorf("read %s response: %w", path, err)
	}
	if len(body) > maxResponseSize {
		return goipp.Message{}, fmt.Errorf("%s response exceeds %d bytes", path, maxResponseSize)
	}
	var message goipp.Message
	if err := message.DecodeBytes(body); err != nil {
		return goipp.Message{}, fmt.Errorf("decode %s response: %w", path, err)
	}
	if message.RequestID != id {
		return goipp.Message{}, fmt.Errorf("%s returned a mismatched request id", path)
	}
	if goipp.Status(message.Code) >= 0x0100 {
		return goipp.Message{}, fmt.Errorf("%s returned IPP status %s", path, goipp.Status(message.Code))
	}
	return message, nil
}

func encodeRequest(printerURI string, id uint32, profile requestProfile) ([]byte, error) {
	requested := []string{
		"printer-serial-number", "printer-device-id", "printer-make-and-model", "printer-firmware-string-version",
	}
	switch profile {
	case profileIdentity:
	case profileCounter:
		requested = append(requested, "printer-impressions-completed")
	case profileSupplies:
		requested = append(requested, "color-supported", "printer-supply")
	case profileStatus:
		requested = append(requested, "printer-state", "printer-state-reasons")
	default:
		return nil, errors.New("invalid IPP request profile")
	}
	return encodeGetPrinterAttributes(printerURI, id, requested)
}

func encodeGetPrinterAttributes(printerURI string, id uint32, requested []string) ([]byte, error) {
	message := goipp.NewRequest(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, id)
	message.Operation.Add(goipp.MakeAttribute("attributes-charset", goipp.TagCharset, goipp.String("utf-8")))
	message.Operation.Add(goipp.MakeAttribute("attributes-natural-language", goipp.TagLanguage, goipp.String("en")))
	message.Operation.Add(goipp.MakeAttribute("printer-uri", goipp.TagURI, goipp.String(printerURI)))
	attribute := goipp.MakeAttribute("requested-attributes", goipp.TagKeyword, goipp.String(requested[0]))
	for _, name := range requested[1:] {
		attribute.Values.Add(goipp.TagKeyword, goipp.String(name))
	}
	message.Operation.Add(attribute)
	payload, err := message.EncodeBytes()
	if err != nil {
		return nil, fmt.Errorf("encode IPP request: %w", err)
	}
	return payload, nil
}
