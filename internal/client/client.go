package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/commanddelivery"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/worklease"
)

var (
	ErrUnauthorized = errors.New("device token rejected")
	ErrRejected     = errors.New("batch rejected")
)

type RateLimitedError struct{ RetryAfter time.Duration }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("rate limited (429), retry after %s", e.RetryAfter)
}

type ProblemError struct {
	Status int
	Code   string
	Err    error
}

func (e *ProblemError) Error() string { return e.Err.Error() }
func (e *ProblemError) Unwrap() error { return e.Err }

func ProblemCode(err error) string {
	var problem *ProblemError
	if errors.As(err, &problem) {
		return problem.Code
	}
	return ""
}

const (
	ProblemInstallLinkInvalid   = "dca_install_link_invalid"
	ProblemInstallLinkExhausted = "dca_install_link_exhausted"
)

func IsInstallLinkRefusal(err error) bool {
	code := ProblemCode(err)
	return code == ProblemInstallLinkInvalid || code == ProblemInstallLinkExhausted
}

func withProblem(status int, body []byte, err error) error {
	var problem struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(body, &problem) != nil || problem.Code == "" || len(problem.Code) > 80 {
		return err
	}
	return &ProblemError{Status: status, Code: problem.Code, Err: err}
}

func RetryAfter(err error) time.Duration {
	var limited *RateLimitedError
	if errors.As(err, &limited) {
		return limited.RetryAfter
	}
	return 0
}

const maxResponseBytes = 1 << 20

// ADR-0097
type Client struct {
	baseURL string
	version string
	http    *http.Client
	tokenMu sync.RWMutex
	token   string

	proxyURL string
	spkiPins []string

	updateEnvelopeProtocol          atomic.Int32
	modelDefinitionEnvelopeProtocol atomic.Int32

	gzipAccepted atomic.Bool

	recorder Recorder
}

type Recorder interface {
	Record(method, path string, body []byte) (func(status int, err error), error)
}

func WithRecorder(recorder Recorder) Option { return func(c *Client) { c.recorder = recorder } }

const gzipMinBytes = 1024

type Option func(*Client)

func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.http = h } }

func WithToken(token string) Option { return func(c *Client) { c.token = token } }

func New(baseURL, version string, opts ...Option) *Client {
	c := &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		version: version,
	}
	for _, o := range opts {
		o(c)
	}
	if c.http == nil {
		c.http = newHTTPClient(c.baseURL, c.proxyURL, c.spkiPins)
	}
	return c
}

func (c *Client) SetToken(token string) {
	c.tokenMu.Lock()
	c.token = token
	c.tokenMu.Unlock()
}

func (c *Client) Token() string {
	c.tokenMu.RLock()
	defer c.tokenMu.RUnlock()
	return c.token
}

func (c *Client) Enroll(ctx context.Context, code, hostname string) (proto.EnrollResponse, error) {
	var resp proto.EnrollResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/dca/enroll", "",
		proto.EnrollRequest{WorkAssignmentProtocol: worklease.Protocol, Code: code, AgentVersion: c.version, Hostname: hostname, Platform: runtime.GOOS, Architecture: runtime.GOARCH}, &resp)
	return resp, err
}

// ADR-0097
type DeviceAuthorizationParams struct {
	Hostname       string
	InstallTicket  string
	InstallToken   string
	DeviceCode     string
	UserCode       string
	LocalSubnets   []string
	RequestedCIDRs []string
}

func (c *Client) CreateDeviceAuthorization(ctx context.Context, params DeviceAuthorizationParams) (proto.DeviceAuthorizationResponse, error) {
	var response proto.DeviceAuthorizationResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/dca/device-authorizations", "", proto.DeviceAuthorizationRequest{
		WorkAssignmentProtocol: worklease.Protocol, InstallTicket: params.InstallTicket, InstallToken: params.InstallToken,
		DeviceCode: params.DeviceCode, UserCode: params.UserCode,
		AgentVersion: c.version, Hostname: params.Hostname, Platform: runtime.GOOS, Architecture: runtime.GOARCH,
		LocalSubnets: params.LocalSubnets, RequestedCIDRs: params.RequestedCIDRs,
	}, &response)
	return response, err
}

type InstallLinkStatus struct {
	Joinable          bool   `json:"joinable"`
	ServiceName       string `json:"serviceName"`
	ContactName       string `json:"contactName,omitempty"`
	ContactPhone      string `json:"contactPhone,omitempty"`
	ClientName        string `json:"clientName"`
	NetworkName       string `json:"networkName"`
	Installed         bool   `json:"installed"`
	PrintersFound     int    `json:"printersFound"`
	DiscoveryComplete bool   `json:"discoveryComplete"`
}

func (c *Client) InstallLinkStatus(ctx context.Context, installToken string) (InstallLinkStatus, error) {
	var status InstallLinkStatus
	err := c.do(ctx, http.MethodGet, "/api/v1/public/dca/install-link", installToken, nil, &status)
	return status, err
}

func (c *Client) NodeStatusAvailable(ctx context.Context, statusKey string) (bool, error) {
	err := c.do(ctx, http.MethodGet, "/api/v1/public/dca/node-status", statusKey, nil, nil)
	if err == nil {
		return true, nil
	}
	if ProblemCode(err) == "not_found" {
		return false, nil
	}
	return false, err
}

func (c *Client) ReportInstallSetupFailure(ctx context.Context, installToken, code string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/public/dca/install-link/setup-failure", installToken,
		SetupFailureRequest{Code: code}, nil)
}

func (c *Client) PollDeviceAuthorization(ctx context.Context, deviceCode string) (proto.DeviceAuthorizationTokenResponse, error) {
	var response proto.DeviceAuthorizationTokenResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/dca/device-authorizations/token", "",
		proto.DeviceAuthorizationTokenRequest{DeviceCode: deviceCode}, &response)
	return response, err
}

func (c *Client) SendTelemetry(ctx context.Context, batch proto.TelemetryBatch) error {
	if _, err := c.requireToken(); err != nil {
		return err
	}
	if batch.AgentVersion == "" {
		batch.AgentVersion = c.version
	}
	if batch.Platform == "" {
		batch.Platform = runtime.GOOS
	}
	if batch.Architecture == "" {
		batch.Architecture = runtime.GOARCH
	}
	payload, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	return c.SendTelemetryRaw(ctx, payload)
}

func (c *Client) SendTelemetryRaw(ctx context.Context, payload []byte) error {
	token, err := c.requireToken()
	if err != nil {
		return err
	}
	return c.doBody(ctx, http.MethodPost, "/api/v1/dca/telemetry", token, payload, nil)
}

// ADR-0097
func (c *Client) Heartbeat(ctx context.Context, health *proto.AgentHealth) (RemoteConfig, error) {
	requestedAt := time.Now()
	var cfg RemoteConfig
	token, err := c.requireToken()
	if err != nil {
		return cfg, err
	}
	err = c.do(ctx, http.MethodPost, "/api/v1/dca/telemetry", token, proto.TelemetryBatch{
		Kind: proto.KindHeartbeat, BatchID: "heartbeat", AgentVersion: c.version,
		Platform: runtime.GOOS, Architecture: runtime.GOARCH, Health: health,
	}, &cfg)
	cfg.ControlRequestedAt = requestedAt
	return cfg, err
}

// ADR-0097
func (c *Client) Revoke(ctx context.Context) error {
	token, err := c.requireToken()
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/api/v1/dca/revoke", token, nil, nil)
}

// ADR-0097
func (c *Client) AckDecommission(ctx context.Context) error {
	token, err := c.requireToken()
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/api/v1/dca/decommissioned", token, nil, nil)
}

func (c *Client) ApproveUpdate(ctx context.Context, targetVersion string, manifestSequence uint64) error {
	token, err := c.requireToken()
	if err != nil {
		return err
	}
	body := UpdateApprovalRequest{TargetVersion: targetVersion, ManifestSequence: manifestSequence}
	return c.do(ctx, http.MethodPost, "/api/v1/dca/update-approval", token, body, nil)
}

type SetupFailureRequest struct {
	Code string `json:"code"`
}

type UpdateApprovalRequest struct {
	TargetVersion    string `json:"target_version"`
	ManifestSequence uint64 `json:"manifest_sequence"`
}

type DeviceWalkFailureRequest struct {
	Reason string `json:"reason"`
}

// ADR-0097 ADR-0649
type RemoteConfig struct {
	CommandDelivery              *commanddelivery.Delivery `json:"command_delivery,omitempty"`
	ControlRequestedAt           time.Time                 `json:"-"`
	WorkAssignmentRequired       bool                      `json:"work_assignment_required,omitempty"`
	WorkAssignment               *worklease.Assignment     `json:"work_assignment,omitempty"`
	CIDRs                        []string                  `json:"cidrs,omitempty"`
	Intervals                    *RemoteIntervals          `json:"intervals,omitempty"`
	Collection                   *RemoteCollection         `json:"collection,omitempty"`
	Discovery                    *RemoteDiscovery          `json:"discovery,omitempty"`
	LocalConnector               *RemoteLocalConnector     `json:"local_connector,omitempty"`
	BillingAnchorDay             int                       `json:"billing_anchor_day,omitempty"`
	Role                         string                    `json:"role,omitempty"`
	Decommission                 bool                      `json:"decommission,omitempty"`
	AcceptGzip                   bool                      `json:"accept_gzip,omitempty"`
	ModelDefinitionsDigest       string                    `json:"model_definitions_digest,omitempty"`
	ModelDefinitionsShadowDigest string                    `json:"model_definitions_shadow_digest,omitempty"`
	Update                       *RemoteUpdate             `json:"update,omitempty"`
	TokenRotation                *RemoteTokenRotation      `json:"token_rotation,omitempty"`
	DeviceWalks                  []RemoteDeviceWalk        `json:"device_walks,omitempty"`
	Evidence                     bool                      `json:"evidence,omitempty"`
	EvidencePlanDigest           string                    `json:"evidence_plan_digest,omitempty"`
}

type RemoteDeviceWalk struct {
	RequestID    string `json:"request_id"`
	Serial       string `json:"serial"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Host         string `json:"host,omitempty"`
	SysObjectID  string `json:"sys_object_id,omitempty"`
}

type DeviceWalkUpload struct {
	AgentVersion string `json:"agent_version"`
	Stats        any    `json:"stats"`
	Fixture      any    `json:"fixture"`
}

func (c *Client) UploadDeviceWalk(ctx context.Context, requestID string, upload DeviceWalkUpload) error {
	token, err := c.requireToken()
	if err != nil {
		return err
	}
	if upload.AgentVersion == "" {
		upload.AgentVersion = c.version
	}
	return c.do(ctx, http.MethodPost, "/api/v1/dca/device-walks/"+url.PathEscape(requestID), token, upload, nil)
}

func (c *Client) ReportDeviceWalkFailure(ctx context.Context, requestID, reason string) error {
	token, err := c.requireToken()
	if err != nil {
		return err
	}
	body := DeviceWalkFailureRequest{Reason: reason}
	return c.do(ctx, http.MethodPost, "/api/v1/dca/device-walks/"+url.PathEscape(requestID)+"/failure", token, body, nil)
}

type RemoteTokenRotation struct {
	Token       string    `json:"token"`
	RequestedAt time.Time `json:"requested_at"`
}

// ADR-0097
type RemoteUpdate struct {
	TargetVersion    string `json:"target_version"`
	ManifestSequence uint64 `json:"manifest_sequence"`
	ManifestDigest   string `json:"manifest_digest"`
	RetryToken       string `json:"retry_token,omitempty"`
	ManualRequest    bool   `json:"manual_request,omitempty"`
}

type RemoteDiscovery struct {
	WSDiscoveryEnabled *bool `json:"ws_discovery_enabled,omitempty"`
}

type RemoteLocalConnector struct {
	IPPUSBEnabled *bool `json:"ipp_usb_enabled,omitempty"`
}

// ADR-0649
type RemoteCollection struct {
	CountersEnabled *bool `json:"counters_enabled,omitempty"`
	SuppliesEnabled *bool `json:"supplies_enabled,omitempty"`
	ErrorsEnabled   *bool `json:"errors_enabled,omitempty"`
	LegacyCounters  *bool `json:"legacy_counters,omitempty"`
}

type RemoteIntervals struct {
	CountersMinutes  int    `json:"counters_minutes,omitempty"`
	SuppliesMinutes  int    `json:"supplies_minutes,omitempty"`
	StatusMinutes    int    `json:"status_minutes,omitempty"`
	HeartbeatMinutes int    `json:"heartbeat_minutes,omitempty"`
	DiscoveryMinutes int    `json:"discovery_minutes,omitempty"`
	ReportTime       string `json:"report_time,omitempty"`
	Timezone         string `json:"timezone,omitempty"`
}

func (c *Client) FetchConfig(ctx context.Context) (RemoteConfig, error) {
	requestedAt := time.Now()
	token, err := c.requireToken()
	if err != nil {
		return RemoteConfig{}, err
	}
	var cfg RemoteConfig
	err = c.do(ctx, http.MethodGet, "/api/v1/dca/config"+c.envelopeProtocolQuery(), token, nil, &cfg)
	cfg.ControlRequestedAt = requestedAt
	return cfg, err
}

func (c *Client) SetEnvelopeProtocols(updateManifest, modelDefinitions int) {
	c.updateEnvelopeProtocol.Store(int32(updateManifest))
	c.modelDefinitionEnvelopeProtocol.Store(int32(modelDefinitions))
}

func (c *Client) envelopeProtocolQuery() string {
	query := url.Values{}
	if protocol := c.updateEnvelopeProtocol.Load(); protocol > 0 {
		query.Set("update_manifest_envelope_protocol", strconv.Itoa(int(protocol)))
	}
	if protocol := c.modelDefinitionEnvelopeProtocol.Load(); protocol > 0 {
		query.Set("model_definition_envelope_protocol", strconv.Itoa(int(protocol)))
	}
	if len(query) == 0 {
		return ""
	}
	return "?" + query.Encode()
}

func (c *Client) FetchModelDefinitions(ctx context.Context, expectedDigest string) ([]byte, error) {
	return c.fetchSignedEnvelope(ctx, "/api/v1/dca/model-definitions", expectedDigest, modeldefs.MaxEnvelopeBytes, "model definitions")
}

func (c *Client) FetchShadowModelDefinitions(ctx context.Context, expectedDigest string) ([]byte, error) {
	return c.fetchSignedEnvelope(ctx, "/api/v1/dca/model-definitions/shadow", expectedDigest, modeldefs.MaxEnvelopeBytes, "shadow model definitions")
}

func (c *Client) FetchUpdateManifest(ctx context.Context, expectedDigest string) ([]byte, error) {
	return c.fetchSignedEnvelope(ctx, "/api/v1/dca/update-manifest", expectedDigest, agentupdate.MaxEnvelopeBytes, "agent update manifest")
}

func (c *Client) FetchModelDefinitionsV2(ctx context.Context, expectedDigest string) ([]byte, error) {
	return c.fetchSignedEnvelope(ctx, "/api/v1/dca/model-definitions-v2", expectedDigest, modeldefs.MaxEnvelopeBytes, "model definitions")
}

func (c *Client) FetchShadowModelDefinitionsV2(ctx context.Context, expectedDigest string) ([]byte, error) {
	return c.fetchSignedEnvelope(ctx, "/api/v1/dca/model-definitions-v2/shadow", expectedDigest, modeldefs.MaxEnvelopeBytes, "shadow model definitions")
}

func (c *Client) FetchUpdateManifestV2(ctx context.Context, expectedDigest string) ([]byte, error) {
	return c.fetchSignedEnvelope(ctx, "/api/v1/dca/update-manifest-v2", expectedDigest, agentupdate.MaxEnvelopeBytes, "agent update manifest")
}

func (c *Client) DownloadUpdateCandidate(ctx context.Context, verified *agentupdate.Verified, now time.Time, goos, goarch, directory string) (string, error) {
	return agentupdate.DownloadCandidateWithFallback(ctx, c.http, verified, now, goos, goarch, directory, c.updateArtifactFallback)
}

func (c *Client) updateArtifactFallback(ctx context.Context, version string, artifact agentupdate.Artifact) (*http.Request, error) {
	token, err := c.requireToken()
	if err != nil {
		return nil, err
	}
	signed, err := url.Parse(artifact.URL)
	if err != nil {
		return nil, fmt.Errorf("parse update artifact URL: %w", err)
	}
	name := signed.Path[strings.LastIndex(signed.Path, "/")+1:]
	if name == "" || strings.ContainsAny(name, `\?#%`) {
		return nil, errors.New("update artifact URL has no file name")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/api/v1/dca/update-artifacts/v"+url.PathEscape(version)+"/"+url.PathEscape(name), nil)
	if err != nil {
		return nil, fmt.Errorf("build update artifact fallback request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	return request, nil
}

// ADR-0097
func (c *Client) fetchSignedEnvelope(ctx context.Context, path, expectedDigest string, maximum int64, label string) ([]byte, error) {
	token, err := c.requireToken()
	if err != nil {
		return nil, err
	}
	if !validSHA256Digest(expectedDigest) {
		return nil, fmt.Errorf("invalid expected %s digest", label)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build %s request: %w", label, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	artifactClient := *c.http
	artifactClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := artifactClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", label, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maximum+1))
	if readErr != nil {
		return nil, fmt.Errorf("read %s: %w", label, readErr)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, ErrUnauthorized
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s: status %d %s", label, resp.StatusCode, snippet(raw))
	}
	if len(raw) == 0 || int64(len(raw)) > maximum {
		return nil, fmt.Errorf("%s envelope is empty or oversized", label)
	}
	digest := sha256.Sum256(raw)
	actualDigest := fmt.Sprintf("%x", digest[:])
	etag := strings.Trim(resp.Header.Get("ETag"), `"`)
	if actualDigest != expectedDigest || etag != expectedDigest {
		return nil, fmt.Errorf("%s digest or ETag mismatch", label)
	}
	return raw, nil
}

func validSHA256Digest(digest string) bool {
	if len(digest) != sha256.Size*2 {
		return false
	}
	for _, character := range digest {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}

func (c *Client) EnableGzip() { c.gzipAccepted.Store(true) }

var gzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

func gzipBody(body []byte) ([]byte, error) {
	var compressed bytes.Buffer
	writer := gzipWriters.Get().(*gzip.Writer)
	writer.Reset(&compressed)
	_, err := writer.Write(body)
	if closeErr := writer.Close(); err == nil {
		err = closeErr
	}
	writer.Reset(io.Discard)
	gzipWriters.Put(writer)
	return compressed.Bytes(), err
}

func (c *Client) do(ctx context.Context, method, path, token string, reqBody, respOut any) error {
	var buf bytes.Buffer
	if reqBody != nil {
		if err := json.NewEncoder(&buf).Encode(reqBody); err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
	}
	return c.doBody(ctx, method, path, token, buf.Bytes(), respOut)
}

// ADR-0097
// ADR-0647
func (c *Client) doBody(ctx context.Context, method, path, token string, body []byte, respOut any) error {
	recorded := func(int, error) {}
	if c.recorder != nil {
		done, err := c.recorder.Record(method, path, body)
		if err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
		recorded = done
	}
	gzipped := false
	if c.gzipAccepted.Load() && len(body) >= gzipMinBytes {
		if compressed, err := gzipBody(body); err == nil && len(compressed) < len(body) {
			body = compressed
			gzipped = true
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if gzipped {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		err = withoutRedirectLocation(err)
		recorded(0, err)
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	recorded(resp.StatusCode, nil)
	body, bodyErr := readBoundedResponseBody(resp.Body)

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if respOut != nil {
			if bodyErr != nil {
				return fmt.Errorf("%s %s: %w", method, path, bodyErr)
			}
			if err := json.Unmarshal(body, respOut); err != nil {
				return fmt.Errorf("decode response: %w", err)
			}
		}
		return nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return ErrUnauthorized
	case resp.StatusCode == http.StatusTooManyRequests:
		return &RateLimitedError{RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
	case isPermanentRejection(resp.StatusCode):
		return withProblem(resp.StatusCode, body, fmt.Errorf("%w: %s %d %s", ErrRejected, path, resp.StatusCode, snippet(body)))
	default:
		return withProblem(resp.StatusCode, body, fmt.Errorf("%s %s: status %d %s", method, path, resp.StatusCode, snippet(body)))
	}
}

func readBoundedResponseBody(reader io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxResponseBytes+1))
	if err != nil {
		return body, fmt.Errorf("read response body: %w", err)
	}
	if len(body) > maxResponseBytes {
		return body[:maxResponseBytes], fmt.Errorf("response body exceeds %d bytes", maxResponseBytes)
	}
	return body, nil
}

// ADR-0097
func isPermanentRejection(status int) bool {
	switch status {
	case http.StatusBadRequest,
		http.StatusNotFound,
		http.StatusMethodNotAllowed,
		http.StatusNotAcceptable,
		http.StatusGone,
		http.StatusLengthRequired,
		http.StatusRequestEntityTooLarge,
		http.StatusRequestURITooLong,
		http.StatusUnsupportedMediaType,
		http.StatusRequestedRangeNotSatisfiable,
		http.StatusUnprocessableEntity,
		http.StatusUpgradeRequired,
		http.StatusPreconditionRequired,
		http.StatusRequestHeaderFieldsTooLarge,
		http.StatusUnavailableForLegalReasons:
		return true
	default:
		return false
	}
}

func parseRetryAfter(value string) time.Duration {
	if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	return 0
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

func (c *Client) requireToken() (string, error) {
	token := c.Token()
	if token == "" {
		return "", ErrUnauthorized
	}
	return token, nil
}
