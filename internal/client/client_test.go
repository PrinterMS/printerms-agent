package client

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func TestEnrollPostsTheCodeAndReturnsTheToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dca/enroll" || r.Method != http.MethodPost {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var req proto.EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Code != "CODE123" || req.WorkAssignmentProtocol != 1 {
			t.Errorf("code = %q", req.Code)
		}
		_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: "a1", Token: "dca_live_tok", TokenPrefix: "dca_live_to"})
	}))
	defer srv.Close()

	c := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()))
	resp, err := c.Enroll(context.Background(), "CODE123", "host1")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.Token != "dca_live_tok" || resp.AgentID != "a1" {
		t.Fatalf("enroll response wrong: %+v", resp)
	}
}

func TestCreateDeviceAuthorizationSendsPrecommittedCodes(t *testing.T) {
	const (
		installTicket = "dca_install_private"
		deviceCode    = "dca_device_private"
		userCode      = "ABCD-EFGH"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dca/device-authorizations" || r.Method != http.MethodPost {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var request proto.DeviceAuthorizationRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if request.WorkAssignmentProtocol != 1 || request.InstallTicket != installTicket || request.DeviceCode != deviceCode || request.UserCode != userCode ||
			len(request.LocalSubnets) != 1 || request.LocalSubnets[0] != "192.168.1.0/24" {
			t.Errorf("precommitted request fields = %+v", request)
		}
		_ = json.NewEncoder(w).Encode(proto.DeviceAuthorizationResponse{
			DeviceCode: deviceCode, UserCode: userCode,
		})
	}))
	defer srv.Close()

	apiClient := New(srv.URL, "1.3.1", WithHTTPClient(srv.Client()))
	response, err := apiClient.CreateDeviceAuthorization(context.Background(), DeviceAuthorizationParams{
		Hostname: "host1", InstallTicket: installTicket, DeviceCode: deviceCode, UserCode: userCode,
		LocalSubnets: []string{"192.168.1.0/24"},
	})
	if err != nil {
		t.Fatalf("CreateDeviceAuthorization: %v", err)
	}
	if response.DeviceCode != deviceCode || response.UserCode != userCode {
		t.Fatalf("response = %+v", response)
	}
}

func TestCreatePublicDeviceAuthorizationOmitsTicket(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw map[string]any
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if _, present := raw["install_ticket"]; present {
			t.Errorf("public request sent install_ticket: %v", raw)
		}
		if _, present := raw["local_subnets"]; present {
			t.Errorf("empty subnets must be omitted for older servers: %v", raw)
		}
		if _, present := raw["requested_cidrs"]; present {
			t.Errorf("empty requested ranges must be omitted (the server rejects unknown fields): %v", raw)
		}
		_ = json.NewEncoder(w).Encode(proto.DeviceAuthorizationResponse{DeviceCode: "d", UserCode: "ABCD-EFGH"})
	}))
	defer srv.Close()
	apiClient := New(srv.URL, "1.3.1", WithHTTPClient(srv.Client()))
	if _, err := apiClient.CreateDeviceAuthorization(context.Background(), DeviceAuthorizationParams{
		Hostname: "host1", DeviceCode: "d", UserCode: "ABCD-EFGH", RequestedCIDRs: []string{},
	}); err != nil {
		t.Fatalf("CreateDeviceAuthorization: %v", err)
	}
}

func TestCreateDeviceAuthorizationSendsRequestedCIDRs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if got := string(raw["requested_cidrs"]); got != `["10.20.0.0/24","10.20.1.15"]` {
			t.Errorf("requested_cidrs = %s", got)
		}
		_ = json.NewEncoder(w).Encode(proto.DeviceAuthorizationResponse{DeviceCode: "d", UserCode: "ABCD-EFGH"})
	}))
	defer srv.Close()
	apiClient := New(srv.URL, "1.3.1", WithHTTPClient(srv.Client()))
	if _, err := apiClient.CreateDeviceAuthorization(context.Background(), DeviceAuthorizationParams{
		Hostname: "host1", DeviceCode: "d", UserCode: "ABCD-EFGH",
		RequestedCIDRs: []string{"10.20.0.0/24", "10.20.1.15"},
	}); err != nil {
		t.Fatalf("CreateDeviceAuthorization: %v", err)
	}
}

func TestSendTelemetrySendsTheTokenAndStampsTheAgentVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer dca_live_tok" {
			t.Errorf("authorization = %q", got)
		}
		var batch proto.TelemetryBatch
		_ = json.NewDecoder(r.Body).Decode(&batch)
		if batch.Kind != proto.KindCounters || batch.AgentVersion != "1.0.0" {
			t.Errorf("batch wrong: %+v", batch)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	c := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("dca_live_tok"))
	total := int64(100)
	err := c.SendTelemetry(context.Background(), proto.TelemetryBatch{
		BatchID: "b1", Kind: proto.KindCounters,
		Counters: []proto.CounterReading{{Device: proto.DeviceRef{Serial: "S1"}, Total: &total}},
	})
	if err != nil {
		t.Fatalf("SendTelemetry: %v", err)
	}
}

func TestOnlyAllowlistedStatusesArePermanentRejections(t *testing.T) {
	tests := []struct {
		status  int
		wantErr error
	}{
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrUnauthorized},
		{http.StatusUnprocessableEntity, ErrRejected},
		{http.StatusBadRequest, ErrRejected},
		{http.StatusNotFound, ErrRejected},
		{http.StatusRequestEntityTooLarge, ErrRejected},
		{http.StatusUnsupportedMediaType, ErrRejected},
		{http.StatusRequestTimeout, nil},
		{http.StatusConflict, nil},
		{http.StatusLocked, nil},
		{http.StatusFailedDependency, nil},
		{http.StatusTooEarly, nil},
		{http.StatusTooManyRequests, nil},
		{http.StatusServiceUnavailable, nil},
	}
	for _, tc := range tests {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
		}))
		c := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("t"))
		err := c.SendTelemetry(context.Background(), proto.TelemetryBatch{
			BatchID: "b1", Kind: proto.KindStatus,
			Statuses: []proto.DeviceStatus{{Device: proto.DeviceRef{Serial: "S1"}}},
		})
		srv.Close()
		if err == nil {
			t.Errorf("status %d: expected an error", tc.status)
			continue
		}
		if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
			t.Errorf("status %d: got %v, want errors.Is %v", tc.status, err, tc.wantErr)
		}
		if tc.wantErr == nil && (errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrRejected)) {
			t.Errorf("status %d: %v should be transient, not a sentinel", tc.status, err)
		}
	}
}

func TestSendTelemetryWithoutTokenIsUnauthorized(t *testing.T) {
	c := New("http://unused", "1.0.0")
	if err := c.SendTelemetry(context.Background(), proto.TelemetryBatch{BatchID: "b", Kind: proto.KindHeartbeat}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("no token: want ErrUnauthorized, got %v", err)
	}
}

func TestHeartbeatReturnsRemoteConfig(t *testing.T) {
	deviceCount, pending, deadLetters, storedBytes, full := 7, 12, 2, int64(4096), false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch proto.TelemetryBatch
		_ = json.NewDecoder(r.Body).Decode(&batch)
		if batch.Kind != proto.KindHeartbeat {
			t.Errorf("kind = %q, want heartbeat", batch.Kind)
		}
		if batch.Health == nil || batch.Health.DeviceCount == nil || *batch.Health.DeviceCount != deviceCount ||
			batch.Health.OutboxPendingBatches == nil || *batch.Health.OutboxPendingBatches != pending ||
			batch.Health.OutboxDeadLetterBatches == nil || *batch.Health.OutboxDeadLetterBatches != deadLetters ||
			batch.Health.OutboxStoredBytes == nil || *batch.Health.OutboxStoredBytes != storedBytes ||
			batch.Health.OutboxCapacityReached == nil || *batch.Health.OutboxCapacityReached != full {
			t.Errorf("health = %+v, want device=%d pending=%d dead=%d bytes=%d full=%t", batch.Health, deviceCount, pending, deadLetters, storedBytes, full)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok", "role": "active", "billing_anchor_day": 28,
			"cidrs": []string{"192.168.50.0/24"}, "commands": []string{"sweep"},
			"accept_gzip":              true,
			"model_definitions_digest": strings.Repeat("a", 64),
			"update": map[string]any{
				"target_version": "1.4.0", "manifest_sequence": 42,
				"manifest_digest": strings.Repeat("b", 64),
			},
		})
	}))
	defer srv.Close()

	c := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("dca_live_tok"))
	cfg, err := c.Heartbeat(context.Background(), &proto.AgentHealth{
		DeviceCount: &deviceCount, OutboxPendingBatches: &pending, OutboxDeadLetterBatches: &deadLetters,
		OutboxStoredBytes: &storedBytes, OutboxCapacityReached: &full,
	})
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if cfg.Role != "active" || cfg.BillingAnchorDay != 28 || !cfg.AcceptGzip {
		t.Fatalf("config not parsed from heartbeat response: %+v", cfg)
	}
	if cfg.ModelDefinitionsDigest != strings.Repeat("a", 64) {
		t.Fatalf("model definitions digest = %q", cfg.ModelDefinitionsDigest)
	}
	if cfg.Update == nil || cfg.Update.TargetVersion != "1.4.0" || cfg.Update.ManifestSequence != 42 ||
		cfg.Update.ManifestDigest != strings.Repeat("b", 64) {
		t.Fatalf("update assignment = %+v", cfg.Update)
	}
	if len(cfg.CIDRs) != 1 || cfg.CIDRs[0] != "192.168.50.0/24" {
		t.Fatalf("cidrs = %v", cfg.CIDRs)
	}
	if cfg.CommandDelivery != nil {
		t.Fatalf("a bare commands list decoded as a delivery: %+v", cfg.CommandDelivery)
	}
}

func TestFetchModelDefinitionsRequiresAdvertisedDigestAndETag(t *testing.T) {
	body := []byte(`{"schema_version":1}`)
	digest := sha256.Sum256(body)
	expectedDigest := fmt.Sprintf("%x", digest[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dca/model-definitions" || r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("unexpected request path/auth: %s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		w.Header().Set("ETag", `"`+expectedDigest+`"`)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	client := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("token"))

	raw, err := client.FetchModelDefinitions(context.Background(), expectedDigest)

	if err != nil || string(raw) != string(body) {
		t.Fatalf("FetchModelDefinitions() = %q, %v", raw, err)
	}
}

func TestFetchModelDefinitionsRejectsDigestMismatchAndRedirect(t *testing.T) {
	body := []byte(`{"schema_version":1}`)
	digest := sha256.Sum256(body)
	expectedDigest := fmt.Sprintf("%x", digest[:])
	targetRequests := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetRequests++
		_, _ = w.Write(body)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	mismatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"`+strings.Repeat("b", 64)+`"`)
		_, _ = w.Write(body)
	}))
	defer mismatch.Close()

	redirectClient := New(redirect.URL, "1.0.0", WithHTTPClient(redirect.Client()), WithToken("token"))
	_, redirectErr := redirectClient.FetchModelDefinitions(context.Background(), expectedDigest)
	mismatchClient := New(mismatch.URL, "1.0.0", WithHTTPClient(mismatch.Client()), WithToken("token"))
	_, mismatchErr := mismatchClient.FetchModelDefinitions(context.Background(), expectedDigest)

	if redirectErr == nil || targetRequests != 0 {
		t.Fatalf("redirect FetchModelDefinitions() error = %v, target requests = %d", redirectErr, targetRequests)
	}
	if mismatchErr == nil || !strings.Contains(mismatchErr.Error(), "mismatch") {
		t.Fatalf("mismatch FetchModelDefinitions() error = %v", mismatchErr)
	}
}

func TestFetchUpdateManifestRequiresAssignedDigestAndFixedPath(t *testing.T) {
	body := []byte(`{"schema_version":1}`)
	digest := sha256.Sum256(body)
	expectedDigest := fmt.Sprintf("%x", digest[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dca/update-manifest" || r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("unexpected request path/auth: %s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		w.Header().Set("ETag", `"`+expectedDigest+`"`)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	client := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("token"))

	raw, err := client.FetchUpdateManifest(context.Background(), expectedDigest)
	if err != nil || string(raw) != string(body) {
		t.Fatalf("FetchUpdateManifest() = %q, %v", raw, err)
	}
	if _, err := client.FetchUpdateManifest(context.Background(), "not-a-digest"); err == nil {
		t.Fatal("FetchUpdateManifest() accepted an invalid assigned digest")
	}
}

func TestHeartbeatBareAckIsZeroConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	}))
	defer srv.Close()

	c := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("dca_live_tok"))
	cfg, err := c.Heartbeat(context.Background(), nil)
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if cfg.Decommission || cfg.Role != "" || len(cfg.CIDRs) != 0 || cfg.Intervals != nil {
		t.Fatalf("bare ack must decode to a zero config, got %+v", cfg)
	}
}

func TestHeartbeatRejectsOversizedResponseEvenWhenTruncatedJSONWouldParse(t *testing.T) {
	payload := `{"status":"ok","role":"standby"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, payload)
		_, _ = io.WriteString(w, strings.Repeat(" ", maxResponseBytes-len(payload)+1))
	}))
	defer srv.Close()

	c := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("dca_live_tok"))
	if _, err := c.Heartbeat(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized heartbeat response error = %v", err)
	}
}

func TestReadBoundedResponseBodyRejectsTerminalReadError(t *testing.T) {
	wantErr := errors.New("connection reset")
	reader := &terminalErrorReader{payload: []byte(`{"status":"ok"}`), err: wantErr}
	body, err := readBoundedResponseBody(reader)
	if !errors.Is(err, wantErr) || string(body) != `{"status":"ok"}` {
		t.Fatalf("readBoundedResponseBody() = %q, %v", body, err)
	}
}

type terminalErrorReader struct {
	payload []byte
	err     error
}

func (reader *terminalErrorReader) Read(destination []byte) (int, error) {
	if len(reader.payload) == 0 {
		return 0, reader.err
	}
	written := copy(destination, reader.payload)
	reader.payload = reader.payload[written:]
	return written, nil
}

func TestSendTelemetryCompressesOnlyLargeBodiesAfterTheServerAcceptsGzip(t *testing.T) {
	type seen struct {
		encoding string
		batch    proto.TelemetryBatch
	}
	var requests []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var src io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Errorf("bad gzip body: %v", err)
				return
			}
			defer func() { _ = gz.Close() }()
			src = gz
		}
		var batch proto.TelemetryBatch
		if err := json.NewDecoder(src).Decode(&batch); err != nil {
			t.Errorf("decode body: %v", err)
		}
		requests = append(requests, seen{encoding: r.Header.Get("Content-Encoding"), batch: batch})
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	c := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("dca_live_tok"))
	big := proto.TelemetryBatch{BatchID: "big", Kind: proto.KindCounters}
	total := int64(123456)
	for i := 0; i < 50; i++ {
		big.Counters = append(big.Counters, proto.CounterReading{
			Device: proto.DeviceRef{Serial: fmt.Sprintf("SERIAL-%03d", i), Manufacturer: "Ricoh", Model: "IM C3000", IPAddress: "192.168.1.100"},
			Total:  &total,
		})
	}

	if err := c.SendTelemetry(context.Background(), big); err != nil {
		t.Fatalf("SendTelemetry (pre-gzip): %v", err)
	}
	c.EnableGzip()
	if err := c.SendTelemetry(context.Background(), big); err != nil {
		t.Fatalf("SendTelemetry (gzip): %v", err)
	}
	small := proto.TelemetryBatch{BatchID: "small", Kind: proto.KindStatus,
		Statuses: []proto.DeviceStatus{{Device: proto.DeviceRef{Serial: "S1"}}}}
	if err := c.SendTelemetry(context.Background(), small); err != nil {
		t.Fatalf("SendTelemetry (small): %v", err)
	}

	if len(requests) != 3 {
		t.Fatalf("saw %d requests, want 3", len(requests))
	}
	if requests[0].encoding != "" {
		t.Fatal("body compressed before the server advertised accept_gzip")
	}
	if requests[1].encoding != "gzip" {
		t.Fatal("large body not compressed after EnableGzip")
	}
	if len(requests[1].batch.Counters) != 50 || requests[1].batch.Counters[7].Device.Serial != "SERIAL-007" {
		t.Fatalf("gzipped batch did not inflate to the original payload: %d counters", len(requests[1].batch.Counters))
	}
	if requests[2].encoding != "" {
		t.Fatal("tiny body needlessly compressed")
	}
}

func TestControlAssignmentUsesLocalRequestStart(t *testing.T) {
	var receivedAt time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAt = time.Now()
		_, _ = w.Write([]byte(`{"ControlRequestedAt":"2999-01-01T00:00:00Z","work_assignment_required":true,"work_assignment":{"protocol":1,"generation":1,"buckets":[42],"lease_ms":1000}}`))
	}))
	defer server.Close()
	api := New(server.URL, "2.0.0", WithHTTPClient(server.Client()), WithToken("dca_live_test"))
	for _, heartbeat := range []bool{false, true} {
		before := time.Now()
		var response RemoteConfig
		var err error
		if heartbeat {
			response, err = api.Heartbeat(context.Background(), nil)
		} else {
			response, err = api.FetchConfig(context.Background())
		}
		if err != nil {
			t.Fatal(err)
		}
		if response.ControlRequestedAt.Before(before) || response.ControlRequestedAt.After(receivedAt) {
			t.Fatalf("request timestamp was not anchored locally: %v", response.ControlRequestedAt)
		}
		if response.WorkAssignment == nil || !response.WorkAssignmentRequired {
			t.Fatal("work assignment was not decoded")
		}
	}
}

// ADR-0098
func TestRemoteUpdateDecodesManualRequest(t *testing.T) {
	digest := strings.Repeat("b", 64)
	for name, test := range map[string]struct {
		body string
		want bool
	}{
		"requested":    {`{"target_version":"1.4.0","manifest_sequence":42,"manifest_digest":"` + digest + `","manual_request":true}`, true},
		"not required": {`{"target_version":"1.4.0","manifest_sequence":42,"manifest_digest":"` + digest + `"}`, false},
		"explicit off": {`{"target_version":"1.4.0","manifest_sequence":42,"manifest_digest":"` + digest + `","manual_request":false}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var update RemoteUpdate
			if err := json.Unmarshal([]byte(test.body), &update); err != nil {
				t.Fatal(err)
			}
			if update.ManualRequest != test.want {
				t.Fatalf("ManualRequest = %v, want %v", update.ManualRequest, test.want)
			}
		})
	}
	raw, err := json.Marshal(RemoteUpdate{TargetVersion: "1.4.0", ManifestSequence: 42, ManifestDigest: digest})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "manual_request") {
		t.Fatalf("an unset manual_request must be omitted: %s", raw)
	}
}

func TestFetchConfigDeliversTheManualRequestFlag(t *testing.T) {
	digest := strings.Repeat("b", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"update":{"target_version":"1.4.0","manifest_sequence":42,"manifest_digest":"`+digest+`","manual_request":true}}`)
	}))
	defer srv.Close()
	cfg, err := New(srv.URL, "1.0.0", WithToken("t"), WithHTTPClient(srv.Client())).FetchConfig(context.Background())
	if err != nil {
		t.Fatalf("FetchConfig: %v", err)
	}
	if cfg.Update == nil || !cfg.Update.ManualRequest {
		t.Fatalf("update assignment lost manual_request: %+v", cfg.Update)
	}
}

func TestApproveUpdateSendsTheReleaseAndTheProblemCode(t *testing.T) {
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dca/update-approval" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer dca_live_tok" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var body struct {
			TargetVersion    string `json:"target_version"`
			ManifestSequence uint64 `json:"manifest_sequence"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.TargetVersion != "1.12.0" || body.ManifestSequence != 42 {
			t.Errorf("body = %+v", body)
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		if status != http.StatusNoContent {
			_, _ = w.Write([]byte(`{"code":"dca_update_suspended"}`))
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("dca_live_tok"))
	if err := c.ApproveUpdate(context.Background(), "1.12.0", 42); err != nil {
		t.Fatalf("ApproveUpdate: %v", err)
	}
	status = http.StatusConflict
	if err := c.ApproveUpdate(context.Background(), "1.12.0", 42); ProblemCode(err) != "dca_update_suspended" {
		t.Fatalf("refused approval = %v", err)
	}
	if err := New(srv.URL, "1.0.0").ApproveUpdate(context.Background(), "1.12.0", 42); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("without a token = %v", err)
	}
}

func TestRemoteConfigDecodesOnlyReceiptAwareCommands(t *testing.T) {
	var cfg RemoteConfig
	body := `{"commands":["sweep"],"command_delivery":{"id":"0123456789abcdef0123456789abcdef","commands":["poll_status"]}}`
	if err := json.Unmarshal([]byte(body), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.CommandDelivery == nil || cfg.CommandDelivery.ID != "0123456789abcdef0123456789abcdef" ||
		len(cfg.CommandDelivery.Commands) != 1 || cfg.CommandDelivery.Commands[0] != "poll_status" {
		t.Fatalf("command delivery = %+v", cfg.CommandDelivery)
	}
}
