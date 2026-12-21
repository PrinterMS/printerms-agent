package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/semver"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

func TestRemoteUpdateQueueDoesNotBlockControlLoop(t *testing.T) {
	a := newTestAgent(t)
	a.updateRequests = make(chan client.RemoteUpdate, 1)
	assignment := &client.RemoteUpdate{TargetVersion: "2.0.0", ManifestSequence: 2, ManifestDigest: "digest"}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			a.requestRemoteUpdate(context.Background(), assignment)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("control loop blocked")
	}
	if queued := <-a.updateRequests; queued.TargetVersion != "2.0.0" {
		t.Fatalf("assignment lost: %+v", queued)
	}
}

func TestRemoteUpdateWorkerStopsWithLifecycle(t *testing.T) {
	a := newTestAgent(t)
	a.updateRequests = make(chan client.RemoteUpdate, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.remoteUpdateLoop(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker did not stop")
	}
}

func TestHeartbeatReportsUpdateAndUnsupportedHost(t *testing.T) {
	a := newTestAgent(t)
	a.updateStatus = agentupdate.NewStatusStore(filepath.Join(t.TempDir(), "status.json"), nil)
	if err := a.updateStatus.Load(); err != nil {
		t.Fatal(err)
	}
	if err := a.updateStatus.Set(agentupdate.StateInstalling, "2.0.0", 2, ""); err != nil {
		t.Fatal(err)
	}
	health := a.heartbeatHealth()
	if health.Update == nil || health.Update.State != "installing" {
		t.Fatalf("missing progress: %+v", health)
	}
	if health.SelfUpdateSupported == nil || *health.SelfUpdateSupported {
		t.Fatal("unconfigured helper advertised support")
	}
}

func TestRemoteUpdateReportsPolicyFailureWithoutHeartbeatLoop(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir(), Updates: config.UpdateConfig{Mode: config.UpdateModeManaged}}
	a.updateManifests = agentupdate.NewStore(filepath.Join(a.cfg.DataDir, "manifest.json"), agentupdate.TrustRoot{}, nil)
	a.updateStatus = agentupdate.NewStatusStore(filepath.Join(a.cfg.DataDir, "status.json"), nil)
	if err := a.updateStatus.Load(); err != nil {
		t.Fatal(err)
	}
	a.updateRequests = make(chan client.RemoteUpdate, 1)
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/api/v1/dca/telemetry" {
			t.Errorf("unexpected request: %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	}))
	defer srv.Close()
	a.client = client.New(srv.URL, "1.8.0", client.WithToken("test"))
	assignment := &client.RemoteUpdate{TargetVersion: "2.0.0", ManifestSequence: 2, ManifestDigest: "digest"}
	a.refreshUpdateManifest(context.Background(), assignment)
	if status := a.updateStatus.Current(); status == nil || status.State != agentupdate.StateBlockedByPolicy {
		t.Fatalf("status: %+v", status)
	}
	if requests != 1 {
		t.Fatalf("failure not promptly reported: %d", requests)
	}
	a.refreshUpdateManifest(context.Background(), assignment)
	if requests != 1 {
		t.Fatalf("unchanged failure caused feedback loop: %d", requests)
	}
}

// ADR-0087
func TestFailedUpdateAssignmentRetriesWithBackoff(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir(), Updates: config.UpdateConfig{Mode: config.UpdateModeAutomatic}}
	a.updateManifests = agentupdate.NewStore(filepath.Join(a.cfg.DataDir, "manifest.json"), agentupdate.TrustRoot{}, nil)
	a.updateStatus = agentupdate.NewStatusStore(filepath.Join(a.cfg.DataDir, "status.json"), nil)
	if err := a.updateStatus.Load(); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	a.updateNow = func() time.Time { return now }
	manifestFetches, heartbeats := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/dca/update-manifest":
			manifestFetches++
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case "/api/v1/dca/telemetry":
			heartbeats++
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	a.client = client.New(srv.URL, "1.7.0", client.WithToken("test"))
	digest := strings.Repeat("a", 64)
	assignment := &client.RemoteUpdate{TargetVersion: "1.8.0", ManifestSequence: 4, ManifestDigest: digest}

	attempt := func(at time.Duration, wantFetches int) {
		t.Helper()
		now = time.Unix(1_800_000_000, 0).UTC().Add(at)
		a.refreshUpdateManifest(context.Background(), assignment)
		if manifestFetches != wantFetches {
			t.Fatalf("at +%s: manifest fetches = %d, want %d", at, manifestFetches, wantFetches)
		}
	}
	attempt(0, 1)
	if status := a.updateStatus.Current(); status == nil || status.State != agentupdate.StateFailed {
		t.Fatalf("status after failed fetch: %+v", status)
	}
	for range 50 {
		attempt(0, 1)
	}
	attempt(59*time.Second, 1)
	attempt(61*time.Second, 2)
	attempt(61*time.Second+119*time.Second, 2)
	attempt(61*time.Second+121*time.Second, 3)
	if heartbeats != 1 {
		t.Fatalf("heartbeats = %d, want only the first failure report", heartbeats)
	}

	assignment = &client.RemoteUpdate{TargetVersion: "1.8.0", ManifestSequence: 4, ManifestDigest: digest, RetryToken: "retry-1"}
	attempt(61*time.Second+122*time.Second, 4)
	attempt(61*time.Second+123*time.Second, 4)

	assignment = &client.RemoteUpdate{TargetVersion: "1.8.1", ManifestSequence: 5, ManifestDigest: digest}
	attempt(61*time.Second+124*time.Second, 5)
}

func TestUpdateBackoffCapsAtSixHours(t *testing.T) {
	var backoff updateBackoff
	now := time.Unix(1_800_000_000, 0)
	var delay time.Duration
	for range 20 {
		delay = backoff.failed("1.8.0|4|digest", now)
	}
	if delay != updateRetryMaxDelay || !backoff.waiting("1.8.0|4|digest", now.Add(updateRetryMaxDelay-time.Second)) {
		t.Fatalf("delay = %s, want capped at %s", delay, updateRetryMaxDelay)
	}
	if backoff.waiting("1.8.1|5|digest", now) {
		t.Fatal("a different assignment inherited the backoff")
	}
	if got := backoff.failed("1.8.1|5|digest", now); got != updateRetryInitialDelay {
		t.Fatalf("new assignment delay = %s, want %s", got, updateRetryInitialDelay)
	}
}

const (
	soakManifestFile = "agent-update-manifest.json"
	soakStatusFile   = "agent-update-status.json"
	soakFirstSeen    = "agent-update-firstseen.json"
)

type soakTransport struct {
	mu             sync.Mutex
	envelope       []byte
	digest         string
	artifact       []byte
	artifactGets   int
	manifestGets   int
	heartbeatPOST  int
	approvals      []string
	approvalStatus int
	approvalCode   string
	calls          []string
}

func (tr *soakTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	respond := func(status int, body []byte, headers map[string]string) (*http.Response, error) {
		response := &http.Response{
			StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)), Header: make(http.Header), Request: request,
		}
		for key, value := range headers {
			response.Header.Set(key, value)
		}
		return response, nil
	}
	tr.calls = append(tr.calls, request.URL.Path)
	switch {
	case request.URL.Path == "/api/v1/dca/update-approval":
		body, _ := io.ReadAll(request.Body)
		tr.approvals = append(tr.approvals, string(body))
		if tr.approvalStatus != 0 {
			return respond(tr.approvalStatus, []byte(`{"code":"`+tr.approvalCode+`"}`), map[string]string{"Content-Type": "application/problem+json"})
		}
		return respond(http.StatusNoContent, nil, nil)
	case request.URL.Path == "/api/v1/dca/update-manifest":
		tr.manifestGets++
		return respond(http.StatusOK, tr.envelope, map[string]string{"ETag": `"` + tr.digest + `"`})
	case request.URL.Host == "updates.printerms.com":
		tr.artifactGets++
		return respond(http.StatusOK, tr.artifact, nil)
	case request.URL.Path == "/api/v1/dca/telemetry":
		tr.heartbeatPOST++
		return respond(http.StatusOK, []byte(`{"status":"ok"}`), map[string]string{"Content-Type": "application/json"})
	default:
		return respond(http.StatusNotFound, []byte("not found"), nil)
	}
}

func (tr *soakTransport) downloads() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.artifactGets
}

type soakFixture struct {
	t          *testing.T
	root       agentupdate.TrustRoot
	transport  *soakTransport
	assignment client.RemoteUpdate
	dataDir    string
	now        time.Time
	issuedAt   time.Time
}

func newSoakFixture(t *testing.T, issuedOffset time.Duration) *soakFixture {
	t.Helper()
	t0 := time.Date(2026, 10, 21, 8, 0, 0, 0, time.UTC)
	publicKeys := map[string]ed25519.PublicKey{}
	var signers []agentupdate.PrivateSigner
	for _, id := range []string{"update-1", "update-2"} {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publicKeys[id] = publicKey
		signers = append(signers, agentupdate.PrivateSigner{KeyID: id, PrivateKey: privateKey})
	}
	encodedRoot, err := agentupdate.EncodeTrustRoot(2, publicKeys, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := agentupdate.ParseTrustRoot(encodedRoot)
	if err != nil {
		t.Fatal(err)
	}
	artifact := bytes.Repeat([]byte("soak-test-agent-binary"), 512)
	sum := sha256.Sum256(artifact)
	issuedAt := t0.Add(issuedOffset)
	manifest := agentupdate.Manifest{
		SchemaVersion: 1, Sequence: 2, Version: "2.0.0", MinimumSupportedVersion: "0.1.0",
		IssuedAt: issuedAt.Format(time.RFC3339), ExpiresAt: issuedAt.Add(29 * 24 * time.Hour).Format(time.RFC3339),
	}
	for _, platform := range []string{"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"} {
		manifest.Artifacts = append(manifest.Artifacts, agentupdate.Artifact{
			Platform: platform, URL: "https://updates.printerms.com/releases/2.0.0/" + platform + "/printerms-agent",
			SHA256: fmt.Sprintf("%x", sum[:]), Size: int64(len(artifact)),
		})
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := agentupdate.Sign(payload, signers, t0, root)
	if err != nil {
		t.Fatalf("sign soak manifest: %v", err)
	}
	digest := sha256.Sum256(envelope)
	digestHex := fmt.Sprintf("%x", digest[:])
	return &soakFixture{
		t: t, root: root, dataDir: t.TempDir(), now: t0, issuedAt: issuedAt,
		transport: &soakTransport{envelope: envelope, digest: digestHex, artifact: artifact},
		assignment: client.RemoteUpdate{
			TargetVersion: "2.0.0", ManifestSequence: 2, ManifestDigest: digestHex,
		},
	}
}

func (f *soakFixture) agent() *Agent {
	f.t.Helper()
	a := newTestAgent(f.t)
	a.version = "1.0.0"
	a.cfg = &config.Config{
		DataDir: f.dataDir, RuntimeMode: "native", Updates: config.UpdateConfig{Mode: config.UpdateModeAutomatic},
	}
	clock := func() time.Time { return f.now }
	a.updateNow = clock
	a.updateManifests = agentupdate.NewStore(filepath.Join(f.dataDir, soakManifestFile), f.root, clock)
	if err := a.updateManifests.Load(); err != nil {
		f.t.Fatal(err)
	}
	a.updateStatus = agentupdate.NewStatusStore(filepath.Join(f.dataDir, soakStatusFile), clock)
	if err := a.updateStatus.Load(); err != nil {
		f.t.Fatal(err)
	}
	a.client = client.New("https://api.printerms.test", "1.0.0", client.WithToken("test"),
		client.WithHTTPClient(&http.Client{Transport: f.transport}))
	return a
}

func (f *soakFixture) refresh(a *Agent) {
	f.t.Helper()
	assignment := f.assignment
	a.refreshUpdateManifest(context.Background(), &assignment)
}

func (f *soakFixture) wantSoakWait(a *Agent, wantNotBefore time.Time) {
	f.t.Helper()
	if got := f.transport.downloads(); got != 0 {
		f.t.Fatalf("artifact downloads = %d during the soak, want 0", got)
	}
	status := a.updateStatus.Current()
	if status == nil || status.State != "soak_waiting" {
		f.t.Fatalf("status during the soak = %+v, want soak_waiting", status)
	}
	if status.TargetVersion != "2.0.0" || status.ManifestSequence != 2 {
		f.t.Fatalf("soak status names the wrong update: %+v", status)
	}
	if status.NotBefore == nil || !status.NotBefore.Equal(wantNotBefore) {
		f.t.Fatalf("soak not_before = %v, want %s", status.NotBefore, wantNotBefore)
	}
}

// ADR-0085
func TestSoakFutureNotBeforeDoesNotDownloadAndReportsSoakWaiting(t *testing.T) {
	for name, issuedOffset := range map[string]time.Duration{
		"issued before first sight":             -time.Hour,
		"issued_at backdated by more than 24 h": -200 * time.Hour,
		"issued_at slightly ahead of the clock": 10 * time.Minute,
	} {
		t.Run(name, func(t *testing.T) {
			f := newSoakFixture(t, issuedOffset)
			a := f.agent()
			firstSight := f.now
			f.refresh(a)

			wantNotBefore := firstSight.Add(24 * time.Hour)
			if f.issuedAt.After(firstSight) {
				wantNotBefore = f.issuedAt.Add(24 * time.Hour)
			}
			f.wantSoakWait(a, wantNotBefore)

			if current := a.updateManifests.Current(); current == nil || current.Manifest.Version != "2.0.0" {
				t.Fatalf("verified manifest not stored during the soak: %+v", current)
			}
			f.now = f.now.Add(6 * time.Hour)
			f.refresh(a)
			f.wantSoakWait(a, wantNotBefore)
		})
	}
}

// ADR-0085
func TestSoakPastNotBeforeDownloads(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.agent()
	firstSight := f.now
	f.refresh(a)
	f.wantSoakWait(a, firstSight.Add(24*time.Hour))

	f.now = firstSight.Add(24*time.Hour - time.Second)
	f.refresh(a)
	f.wantSoakWait(a, firstSight.Add(24*time.Hour))

	f.now = firstSight.Add(24 * time.Hour)
	f.refresh(a)
	if got := f.transport.downloads(); got != 1 {
		t.Fatalf("artifact downloads at not_before = %d, want 1", got)
	}
	if status := a.updateStatus.Current(); status == nil || status.State == "soak_waiting" || status.NotBefore != nil {
		t.Fatalf("soak_waiting overlay survived the end of the soak: %+v", status)
	}
}

// ADR-0085
func TestSoakFirstSeenSurvivesARestartOverTheSameDataDir(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	firstSight := f.now
	f.refresh(f.agent())
	if got := f.transport.downloads(); got != 0 {
		t.Fatalf("downloads = %d on first sight", got)
	}
	if _, err := os.Stat(filepath.Join(f.dataDir, soakFirstSeen)); err != nil {
		t.Fatalf("first-seen was not persisted: %v", err)
	}

	f.now = firstSight.Add(time.Hour)
	restarted := f.agent()
	f.refresh(restarted)
	f.wantSoakWait(restarted, firstSight.Add(24*time.Hour))

	f.now = firstSight.Add(24*time.Hour + time.Minute)
	again := f.agent()
	f.refresh(again)
	if got := f.transport.downloads(); got != 1 {
		t.Fatalf("downloads after restart past the soak = %d, want 1", got)
	}
}

// ADR-0085
func TestSoakRecordsFirstSeenOnlyAfterTheManifestVerifies(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	tampered := bytes.Replace(f.transport.envelope, []byte(`"payload_base64":"e`), []byte(`"payload_base64":"f`), 1)
	if bytes.Equal(tampered, f.transport.envelope) {
		t.Fatal("test fixture did not tamper with the envelope")
	}
	sum := sha256.Sum256(tampered)
	f.transport.envelope = tampered
	f.transport.digest = fmt.Sprintf("%x", sum[:])
	f.assignment.ManifestDigest = f.transport.digest
	a := f.agent()
	f.refresh(a)
	if status := a.updateStatus.Current(); status == nil || status.State != agentupdate.StateFailed {
		t.Fatalf("status for a tampered manifest = %+v, want failed", status)
	}
	if raw, err := os.ReadFile(filepath.Join(f.dataDir, soakFirstSeen)); err == nil {
		var document struct {
			Entries []json.RawMessage `json:"entries"`
		}
		if json.Unmarshal(raw, &document) == nil && len(document.Entries) != 0 {
			t.Fatalf("first-seen recorded for an unverified manifest: %s", raw)
		}
	}
	if f.transport.downloads() != 0 {
		t.Fatal("a tampered manifest led to a download")
	}
}

// ADR-0085
func TestSoakCorruptFirstSeenFileRestartsTheWaitInsteadOfFailing(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	path := filepath.Join(f.dataDir, soakFirstSeen)
	if err := os.WriteFile(path, []byte("{{{ not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := f.agent()
	f.refresh(a)
	f.wantSoakWait(a, f.now.Add(24*time.Hour))
	raw, err := os.ReadFile(path)
	if err != nil || !json.Valid(raw) {
		t.Fatalf("corrupt first-seen file was not reset to valid JSON: %v %q", err, raw)
	}
}

// ADR-0085
func TestSoakDoesNotChangeTheDurableUpdateFiles(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	a := f.agent()
	f.refresh(a)
	f.wantSoakWait(a, f.now.Add(24*time.Hour))

	stored, err := os.ReadFile(filepath.Join(f.dataDir, soakManifestFile))
	if err != nil {
		t.Fatalf("manifest file: %v", err)
	}
	if !bytes.Equal(stored, f.transport.envelope) {
		t.Fatalf("agent-update-manifest.json bytes changed by first-seen recording:\n got=%s\nwant=%s", stored, f.transport.envelope)
	}
	if entries, err := os.ReadDir(f.dataDir); err == nil {
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".state") && entry.Name() != soakManifestFile+".state" {
				t.Fatalf("unexpected update state file %q", entry.Name())
			}
		}
	}

	raw, err := os.ReadFile(filepath.Join(f.dataDir, soakStatusFile))
	if err == nil {
		if validateErr := legacyR1ValidateStatus(raw); validateErr != nil {
			t.Fatalf("R1-era validateStatus rejects the status file after a soak wait: %v\n%s", validateErr, raw)
		}
		for _, forbidden := range []string{"soak_waiting", "not_before", "approval_required"} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("status file contains %q: %s", forbidden, raw)
			}
		}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}

	if legacyR1ValidateStatus([]byte(`{"schema_version":1,"state":"soak_waiting","target_version":"2.0.0","manifest_sequence":2,"updated_at":"2026-10-21T08:00:00Z"}`)) == nil {
		t.Fatal("legacy validator fixture accepts soak_waiting")
	}

	restarted := f.agent()
	if status := restarted.updateStatus.Current(); status != nil && status.State == "soak_waiting" {
		t.Fatalf("soak_waiting leaked through a restart: %+v", status)
	}
}

// ADR-0085
func TestHeartbeatReportsSoakWaitingWithNotBefore(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	a := f.agent()
	firstSight := f.now
	f.refresh(a)
	health := a.heartbeatHealth()
	if health.Update == nil || health.Update.State != "soak_waiting" ||
		health.Update.TargetVersion != "2.0.0" || health.Update.ManifestSequence != 2 {
		t.Fatalf("heartbeat update health = %+v", health.Update)
	}
	if want := firstSight.Add(24 * time.Hour).Format(time.RFC3339); health.Update.NotBefore != want {
		t.Fatalf("heartbeat not_before = %q, want %q", health.Update.NotBefore, want)
	}
	if health.Update.FailureCode != "" || health.Update.FailureDetail != "" {
		t.Fatalf("a soak wait is not a failure: %+v", health.Update)
	}
	if err := (&proto.TelemetryBatch{BatchID: "hb", Kind: proto.KindHeartbeat, Health: health}).Validate(); err != nil {
		t.Fatalf("the agent cannot send its own soak_waiting heartbeat: %v", err)
	}
	if f.transport.heartbeatPOST == 0 {
		t.Fatal("the soak_waiting state change was not reported promptly")
	}
}

// ADR-0085
func legacyR1ValidateStatus(raw []byte) error {
	var status struct {
		SchemaVersion    int    `json:"schema_version"`
		State            string `json:"state"`
		TargetVersion    string `json:"target_version"`
		ManifestSequence uint64 `json:"manifest_sequence"`
		FailureCode      string `json:"failure_code,omitempty"`
		FailureDetail    string `json:"failure_detail,omitempty"`
		UpdatedAt        string `json:"updated_at"`
	}
	if err := strictjson.Decode(raw, &status, 4096, 6); err != nil {
		return err
	}
	if status.SchemaVersion != 1 {
		return fmt.Errorf("schema_version = %d", status.SchemaVersion)
	}
	states := map[string]bool{
		"manifest_verified": true, "update_required": true, "candidate_staged": true, "installing": true,
		"probation": true, "succeeded": true, "failed": true, "rolled_back": true, "blocked_by_policy": true,
	}
	if !states[status.State] {
		return fmt.Errorf("state %q is invalid", status.State)
	}
	if !semver.IsValid("v"+status.TargetVersion) || strings.TrimPrefix(semver.Canonical("v"+status.TargetVersion), "v") != status.TargetVersion {
		return fmt.Errorf("target_version %q is invalid", status.TargetVersion)
	}
	if status.ManifestSequence == 0 {
		return fmt.Errorf("manifest_sequence must be positive")
	}
	codes := map[string]bool{
		"manifest_fetch": true, "manifest_verify": true, "version_invalid": true, "artifact_download": true,
		"artifact_integrity": true, "install": true, "probation": true, "rollback": true,
	}
	if status.State == "failed" {
		if !codes[status.FailureCode] {
			return fmt.Errorf("failed status requires an allowlisted failure_code")
		}
	} else if status.FailureCode != "" {
		return fmt.Errorf("only failed status may carry failure_code")
	}
	if status.FailureDetail != "" && (status.FailureCode == "" || !agentupdate.ValidFailureDetail(status.FailureDetail)) {
		return fmt.Errorf("failure_detail must be allowlisted and accompany a failure_code")
	}
	updatedAt, err := time.Parse(time.RFC3339, status.UpdatedAt)
	if err != nil || status.UpdatedAt != updatedAt.UTC().Format(time.RFC3339) {
		return fmt.Errorf("updated_at must be canonical UTC RFC3339")
	}
	return nil
}

func (tr *soakTransport) heartbeats() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.heartbeatPOST
}

// ADR-0085
func TestSoakReplayDoesNotResendTheHeartbeat(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	a := f.agent()
	f.refresh(a)
	sent := f.transport.heartbeats()
	if sent == 0 {
		t.Fatal("the soak wait was not reported")
	}
	for range 3 {
		f.now = f.now.Add(time.Hour)
		f.refresh(a)
	}
	if got := f.transport.heartbeats(); got != sent {
		t.Fatalf("progress heartbeats during an unchanged soak = %d, want %d", got, sent)
	}
	if status := a.updateStatus.Current(); status == nil || status.UpdatedAt != "2026-10-21T08:00:00Z" {
		t.Fatalf("a replayed wait moved its timestamp: %+v", status)
	}
}

// ADR-0085
func TestSoakUnwritableFirstSeenStillWaitsThenDownloads(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	if err := os.Mkdir(filepath.Join(f.dataDir, soakFirstSeen), 0o700); err != nil {
		t.Fatal(err)
	}
	a := f.agent()
	firstSight := f.now
	f.refresh(a)
	f.wantSoakWait(a, firstSight.Add(24*time.Hour))

	f.now = firstSight.Add(24 * time.Hour)
	f.refresh(a)
	if got := f.transport.downloads(); got != 1 {
		t.Fatalf("downloads after the in-memory soak = %d, want 1", got)
	}
}

// ADR-0085
func TestSoakDoesNotApplyToTheRunningVersion(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	a := f.agent()
	a.version = "2.0.0"
	a.updateHealthy.Store(true)
	f.refresh(a)
	if status := a.updateStatus.Current(); status == nil || status.State != agentupdate.StateSucceeded || status.NotBefore != nil {
		t.Fatalf("status for the running version = %+v, want succeeded without a soak", status)
	}
	if f.transport.downloads() != 0 {
		t.Fatal("the running version was downloaded")
	}
}

func (f *soakFixture) approvalAgent() *Agent {
	f.t.Helper()
	a := f.agent()
	a.cfg.Updates.Mode = config.UpdateModeApproval
	return a
}

func (f *soakFixture) wantApprovalWait(a *Agent) {
	f.t.Helper()
	if got := f.transport.downloads(); got != 0 {
		f.t.Fatalf("artifact downloads = %d while waiting for approval, want 0", got)
	}
	status := a.updateStatus.Current()
	if status == nil || status.State != agentupdate.StateBlockedByPolicy || status.FailureDetail != "approval_required" {
		f.t.Fatalf("status while waiting for approval = %+v, want blocked_by_policy/approval_required", status)
	}
	if status.FailureCode != "" || status.NotBefore != nil {
		f.t.Fatalf("an approval wait is neither a failure nor a soak: %+v", status)
	}
	if status.TargetVersion != "2.0.0" || status.ManifestSequence != 2 {
		f.t.Fatalf("approval wait names the wrong update: %+v", status)
	}
}

// ADR-0085
func TestApprovalWithoutManualRequestReportsBlockedByPolicyApprovalRequired(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.approvalAgent()
	f.refresh(a)
	f.wantApprovalWait(a)

	if f.transport.manifestGets != 1 {
		t.Fatalf("manifest fetches = %d, want 1", f.transport.manifestGets)
	}
	if current := a.updateManifests.Current(); current == nil || current.Manifest.Version != "2.0.0" {
		t.Fatalf("verified manifest not stored during the approval wait: %+v", current)
	}

	health := a.heartbeatHealth()
	if health.Update == nil || health.Update.State != "blocked_by_policy" || health.Update.FailureDetail != "approval_required" ||
		health.Update.FailureCode != "" || health.Update.NotBefore != "" {
		t.Fatalf("heartbeat update health = %+v", health.Update)
	}
	if health.UpdateMode != "approval" {
		t.Fatalf("heartbeat update_mode = %q, want approval", health.UpdateMode)
	}
	if err := (&proto.TelemetryBatch{BatchID: "hb", Kind: proto.KindHeartbeat, Health: health}).Validate(); err != nil {
		t.Fatalf("the agent cannot send its own approval_required heartbeat: %v", err)
	}
	if f.transport.heartbeats() == 0 {
		t.Fatal("the approval wait was not reported promptly")
	}
}

// ADR-0085
func TestApprovalWaitReplayDoesNotResendTheHeartbeatOrBackOff(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	a := f.approvalAgent()
	f.refresh(a)
	sent := f.transport.heartbeats()
	if sent == 0 {
		t.Fatal("the approval wait was not reported")
	}
	for range 3 {
		f.now = f.now.Add(time.Hour)
		f.refresh(a)
		f.wantApprovalWait(a)
	}
	if got := f.transport.heartbeats(); got != sent {
		t.Fatalf("progress heartbeats during an unchanged approval wait = %d, want %d", got, sent)
	}
	if status := a.updateStatus.Current(); status == nil || status.UpdatedAt != "2026-10-21T08:00:00Z" {
		t.Fatalf("a replayed approval wait moved its timestamp: %+v", status)
	}
	f.assignment.ManualRequest = true
	f.now = f.now.Add(25 * time.Hour)
	f.refresh(a)
	if got := f.transport.downloads(); got != 1 {
		t.Fatalf("downloads after a manual request = %d, want 1 (the wait must not start a retry backoff)", got)
	}
}

// ADR-0085
func TestApprovalWaitIsNeverPersisted(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	a := f.approvalAgent()
	f.refresh(a)
	f.wantApprovalWait(a)

	raw, err := os.ReadFile(filepath.Join(f.dataDir, soakStatusFile))
	if err == nil {
		if validateErr := legacyR1ValidateStatus(raw); validateErr != nil {
			t.Fatalf("R1-era validateStatus rejects the status file after an approval wait: %v\n%s", validateErr, raw)
		}
		if strings.Contains(string(raw), "approval_required") {
			t.Fatalf("status file contains approval_required: %s", raw)
		}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}

	stored, err := os.ReadFile(filepath.Join(f.dataDir, soakManifestFile))
	if err != nil {
		t.Fatalf("manifest file: %v", err)
	}
	if !bytes.Equal(stored, f.transport.envelope) {
		t.Fatal("agent-update-manifest.json bytes changed by the approval wait")
	}

	restarted := f.approvalAgent()
	if status := restarted.updateStatus.Current(); status != nil && status.FailureDetail == "approval_required" {
		t.Fatalf("approval wait leaked through a restart: %+v", status)
	}
	f.refresh(restarted)
	f.wantApprovalWait(restarted)
}

// ADR-0085
func TestApprovalRecordsFirstSeenWhileWaitingSoManualRequestLaterDownloadsImmediately(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.approvalAgent()
	firstSight := f.now
	f.refresh(a)
	f.wantApprovalWait(a)
	if raw, err := os.ReadFile(filepath.Join(f.dataDir, soakFirstSeen)); err != nil || !strings.Contains(string(raw), f.assignment.ManifestDigest) {
		t.Fatalf("first-seen was not recorded while waiting for approval: %v %s", err, raw)
	}

	f.now = firstSight.Add(24*time.Hour + time.Minute)
	f.refresh(a)
	f.wantApprovalWait(a)

	f.assignment.ManualRequest = true
	f.refresh(a)
	if got := f.transport.downloads(); got != 1 {
		t.Fatalf("downloads after a manual request 24 h after first sight = %d, want 1", got)
	}
	if status := a.updateStatus.Current(); status == nil || status.State == agentupdate.StateBlockedByPolicy ||
		status.State == agentupdate.StateSoakWaiting || status.FailureDetail == "approval_required" {
		t.Fatalf("approval overlay survived the manual request: %+v", status)
	}
}

// ADR-0085
func TestApprovalManualRequestSurvivesARestartWithoutRestartingTheSoak(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	firstSight := f.now
	f.refresh(f.approvalAgent())
	waiting := f.approvalAgent()
	f.now = firstSight.Add(time.Hour)
	f.refresh(waiting)
	f.wantApprovalWait(waiting)

	f.now = firstSight.Add(25 * time.Hour)
	f.assignment.ManualRequest = true
	restarted := f.approvalAgent()
	f.refresh(restarted)
	if got := f.transport.downloads(); got != 1 {
		t.Fatalf("downloads after a restart plus a manual request = %d, want 1", got)
	}
}

// ADR-0085
func TestApprovalManualRequestOnAFreshEnvelopeWaitsForTheSoak(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.approvalAgent()
	firstSight := f.now
	f.assignment.ManualRequest = true
	f.refresh(a)

	f.wantSoakWait(a, firstSight.Add(24*time.Hour))
	if status := a.updateStatus.Current(); status.FailureDetail != "" {
		t.Fatalf("a soak wait carries a detail: %+v", status)
	}
	f.now = firstSight.Add(24*time.Hour - time.Second)
	f.refresh(a)
	f.wantSoakWait(a, firstSight.Add(24*time.Hour))

	f.now = firstSight.Add(24 * time.Hour)
	f.refresh(a)
	if got := f.transport.downloads(); got != 1 {
		t.Fatalf("downloads at the end of the soak = %d, want 1", got)
	}
}

// ADR-0085
func TestApprovalManualRequestHonoursAFutureIssuedAt(t *testing.T) {
	f := newSoakFixture(t, 10*time.Minute)
	a := f.approvalAgent()
	f.assignment.ManualRequest = true
	f.refresh(a)
	f.wantSoakWait(a, f.issuedAt.Add(24*time.Hour))
}

// ADR-0085
func TestAutomaticModeIgnoresTheManualRequestFlagAndStillSoaks(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.agent()
	firstSight := f.now
	f.refresh(a)
	f.wantSoakWait(a, firstSight.Add(24*time.Hour))
	if status := a.updateStatus.Current(); status.FailureDetail != "" {
		t.Fatalf("automatic mode reported an approval wait: %+v", status)
	}
	f.now = firstSight.Add(24 * time.Hour)
	f.refresh(a)
	if got := f.transport.downloads(); got != 1 {
		t.Fatalf("automatic mode downloads = %d, want 1 without a manual request", got)
	}
}

// ADR-0085
func TestManagedModeNeverWaitsForApprovalEvenWithAManualRequest(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.agent()
	a.cfg.Updates.Mode = config.UpdateModeManaged
	f.assignment.ManualRequest = true
	f.refresh(a)
	if got := f.transport.downloads(); got != 0 {
		t.Fatalf("managed mode downloaded %d artifacts", got)
	}
	if f.transport.manifestGets != 0 {
		t.Fatalf("managed mode fetched the manifest %d times", f.transport.manifestGets)
	}
	status := a.updateStatus.Current()
	if status == nil || status.State != agentupdate.StateBlockedByPolicy || status.FailureDetail != "" {
		t.Fatalf("managed status = %+v, want plain blocked_by_policy (not approval_required)", status)
	}
	f.now = f.now.Add(72 * time.Hour)
	f.refresh(a)
	if got := f.transport.downloads(); got != 0 {
		t.Fatalf("managed mode downloaded %d artifacts after the soak", got)
	}
}

// ADR-0085
func TestContainerRuntimeStaysManagedWhateverTheLocalConfigAsks(t *testing.T) {
	f := newSoakFixture(t, -48*time.Hour)
	a := f.approvalAgent()
	a.cfg.RuntimeMode = "container"
	f.assignment.ManualRequest = true
	f.refresh(a)
	if got := f.transport.downloads(); got != 0 {
		t.Fatalf("a container downloaded %d artifacts", got)
	}
	status := a.updateStatus.Current()
	if status == nil || status.State != agentupdate.StateBlockedByPolicy || status.FailureDetail != "" {
		t.Fatalf("container status = %+v, want plain blocked_by_policy", status)
	}
}

// ADR-0085
func TestApprovalWaitDoesNotHideATamperedManifest(t *testing.T) {
	f := newSoakFixture(t, -time.Hour)
	tampered := bytes.Replace(f.transport.envelope, []byte(`"payload_base64":"e`), []byte(`"payload_base64":"f`), 1)
	if bytes.Equal(tampered, f.transport.envelope) {
		t.Fatal("test fixture did not tamper with the envelope")
	}
	sum := sha256.Sum256(tampered)
	f.transport.envelope = tampered
	f.transport.digest = fmt.Sprintf("%x", sum[:])
	f.assignment.ManifestDigest = f.transport.digest
	a := f.approvalAgent()
	f.refresh(a)
	if status := a.updateStatus.Current(); status == nil || status.State != agentupdate.StateFailed ||
		status.FailureCode != agentupdate.FailureManifestVerify {
		t.Fatalf("status for a tampered manifest in approval mode = %+v, want failed/manifest_verify", status)
	}
	if raw, err := os.ReadFile(filepath.Join(f.dataDir, soakFirstSeen)); err == nil {
		var document struct {
			Entries []json.RawMessage `json:"entries"`
		}
		if json.Unmarshal(raw, &document) == nil && len(document.Entries) != 0 {
			t.Fatalf("first-seen recorded for an unverified manifest: %s", raw)
		}
	}
}
