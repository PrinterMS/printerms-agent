package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/queue"
)

func TestActivationNoticeUsesHungarianCopy(t *testing.T) {
	var output bytes.Buffer
	expires := time.Date(2026, time.August, 25, 19, 52, 38, 0, time.UTC)
	if err := deviceauth.WriteCodeBanner(&output, "VUDA-NMBX", expires, "sudo printerms-agent --activation-code"); err != nil {
		t.Fatalf("WriteCodeBanner: %v", err)
	}

	for _, expected := range []string{
		"PrinterMS Agent - aktiválásra vár",
		"AKTIVÁLÁSI KÓD: VUDA-NMBX",
		"Érvényes eddig: ",
		"Hálózatok > Új ügynök",
		"magától új kódot kér",
		"sudo printerms-agent --activation-code",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("activation notice does not contain %q:\n%s", expected, output.String())
		}
	}
	if strings.Contains(output.String(), "PrinterMS > Hálózatok") {
		t.Fatalf("activation notice contains removed approval instruction:\n%s", output.String())
	}
}

func TestPrintActivationCodeShowsCurrentCodeOrConnection(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	now := time.Now()
	noSleep := func(time.Duration) {}
	var output bytes.Buffer
	if err := deviceauth.WriteStatus(cfg.ActivationStatusPath(), deviceauth.Status{
		State: deviceauth.StatusWaiting, UserCode: "ABCD-EFGH", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if code := printActivationCode(cfg, &output, time.Minute, time.Now, noSleep); code != 0 || !strings.Contains(output.String(), "AKTIVÁLÁSI KÓD: ABCD-EFGH") {
		t.Fatalf("exit=%d output=%s", code, output.String())
	}

	output.Reset()
	if err := cfg.SaveToken("dca_live_token"); err != nil {
		t.Fatal(err)
	}
	if err := deviceauth.WriteStatus(cfg.ActivationStatusPath(), deviceauth.Status{
		State: deviceauth.StatusApproved, OrganizationName: "Teszt Kft", NetworkName: "Iroda", NodeName: "PC",
	}); err != nil {
		t.Fatal(err)
	}
	if code := printActivationCode(cfg, &output, time.Minute, time.Now, noSleep); code != 0 ||
		!strings.Contains(output.String(), "Az ügynök csatlakozott a PrinterMS-hez.") || !strings.Contains(output.String(), "Hálózat:      Iroda") {
		t.Fatalf("exit=%d output=%s", code, output.String())
	}
}

func TestPrintActivationCodeResumesDormantAgentAndTimesOut(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	if err := deviceauth.WriteStatus(cfg.ActivationStatusPath(), deviceauth.Status{State: deviceauth.StatusDormant}); err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	now := func() time.Time { return clock }
	sleep := func(time.Duration) {
		clock = clock.Add(2 * time.Second)
		if deviceauth.TakeResumeRequest(cfg.ActivationResumePath()) {
			_ = deviceauth.WriteStatus(cfg.ActivationStatusPath(), deviceauth.Status{
				State: deviceauth.StatusWaiting, UserCode: "WXYZ-2345", ExpiresAt: clock.Add(time.Hour),
			})
		}
	}
	var output bytes.Buffer
	if code := printActivationCode(cfg, &output, time.Minute, now, sleep); code != 0 || !strings.Contains(output.String(), "WXYZ-2345") {
		t.Fatalf("exit=%d output=%s", code, output.String())
	}

	output.Reset()
	empty := &config.Config{DataDir: t.TempDir()}
	if code := printActivationCode(empty, &output, 4*time.Second, now, func(time.Duration) { clock = clock.Add(2 * time.Second) }); code != 1 ||
		!strings.Contains(output.String(), "Még nincs aktiválási kód") {
		t.Fatalf("exit=%d output=%s", code, output.String())
	}
}

func TestActivationApprovedAndDeniedBanners(t *testing.T) {
	var output bytes.Buffer
	if err := deviceauth.WriteApprovedBanner(&output, deviceauth.Approval{OrganizationName: "Kft", NetworkName: "Iroda", NodeName: "PC"}); err != nil ||
		!strings.Contains(output.String(), "Szervezet:    Kft") {
		t.Fatalf("approved output=%s err=%v", output.String(), err)
	}
	output.Reset()
	if err := deviceauth.WriteDeniedBanner(&output, "sudo printerms-agent --activation-code"); err != nil || !strings.Contains(output.String(), "--activation-code") {
		t.Fatalf("denied output=%s err=%v", output.String(), err)
	}
}

func TestPrintActivationExpiredExplainsCleanupAndFreshInvitation(t *testing.T) {
	var output bytes.Buffer
	if err := printActivationExpired(&output); err != nil {
		t.Fatalf("printActivationExpired: %v", err)
	}

	for _, expected := range []string{
		"Az aktiválási kód lejárt.",
		"az ügynök fájljai törlésre kerülnek",
		"kérjen új telepítési meghívót",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("expired activation notice does not contain %q:\n%s", expected, output.String())
		}
	}
}

func TestSelfUpdateExecutablePathUsesResolvedAbsolutePath(t *testing.T) {
	original := filepath.Join(t.TempDir(), "installed", "printerms-agent")
	resolved := filepath.Join(t.TempDir(), "canonical", "printerms-agent")

	got := selfUpdateExecutablePath(original, func(path string) (string, error) {
		if path != original {
			t.Fatalf("resolve path = %q, want %q", path, original)
		}
		return resolved, nil
	})
	if got != resolved {
		t.Fatalf("selfUpdateExecutablePath() = %q, want %q", got, resolved)
	}
}

func TestSelfUpdateExecutablePathRetainsInstalledPathWhenResolutionFails(t *testing.T) {
	original := filepath.Join(t.TempDir(), "installed", "printerms-agent")

	got := selfUpdateExecutablePath(original, func(string) (string, error) {
		return "", os.ErrPermission
	})
	if got != original {
		t.Fatalf("selfUpdateExecutablePath() = %q, want original %q", got, original)
	}
}

func TestSelfUpdateExecutablePathRejectsRelativeResolution(t *testing.T) {
	original := filepath.Join(t.TempDir(), "installed", "printerms-agent")

	got := selfUpdateExecutablePath(original, func(string) (string, error) {
		return filepath.Join("relative", "printerms-agent"), nil
	})
	if got != original {
		t.Fatalf("selfUpdateExecutablePath() = %q, want original %q", got, original)
	}
}

func TestRetryPreservedTelemetryRestoresDeadLetters(t *testing.T) {
	cfg := config.Bare()
	cfg.DataDir = t.TempDir()
	q, err := queue.Open(cfg.OutboxPath())
	if err != nil {
		t.Fatalf("open queue: %v", err)
	}
	if err := q.EnqueueMany([]queue.Item{{BatchID: "rejected", Payload: []byte(`{"kind":"counters"}`)}}, queue.Limits{}); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if err := q.DeadLetter("rejected"); err != nil {
		t.Fatalf("dead-letter: %v", err)
	}
	if err := q.Close(); err != nil {
		t.Fatalf("close queue: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := retryPreservedTelemetry(cfg, log); err != nil {
		t.Fatalf("retryPreservedTelemetry: %v", err)
	}

	q, err = queue.Open(cfg.OutboxPath())
	if err != nil {
		t.Fatalf("reopen queue: %v", err)
	}
	defer func() { _ = q.Close() }()
	pending, err := q.PendingBytes(0, math.MaxInt64)
	if err != nil || len(pending) != 1 || pending[0].BatchID != "rejected" {
		t.Fatalf("pending after retry = %+v, %v", pending, err)
	}
	stats, err := q.Stats()
	if err != nil || stats.DeadLetterBatches != 0 {
		t.Fatalf("dead letters after retry = %+v, %v", stats, err)
	}
}

func TestRevokeSelfRequiresServerConfirmation(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name       string
		statusCode int
		wantError  bool
	}{
		{name: "confirmed", statusCode: http.StatusNoContent},
		{name: "already revoked", statusCode: http.StatusUnauthorized},
		{name: "already forbidden", statusCode: http.StatusForbidden},
		{name: "server failure", statusCode: http.StatusServiceUnavailable, wantError: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			const token = "dca_live_revoke_test_token"
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path != "/api/v1/dca/revoke" {
					t.Errorf("request path = %q", request.URL.Path)
				}
				if authorization := request.Header.Get("Authorization"); authorization != "Bearer "+token {
					t.Errorf("Authorization = %q", authorization)
				}
				writer.WriteHeader(testCase.statusCode)
			}))
			defer server.Close()

			configuration := &config.Config{ServerURL: server.URL, DataDir: t.TempDir()}
			if err := os.WriteFile(configuration.TokenPath(), []byte(token), 0o600); err != nil {
				t.Fatal(err)
			}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			err := revokeSelf(configuration, logger)
			if (err != nil) != testCase.wantError {
				t.Fatalf("revokeSelf() error = %v, wantError = %t", err, testCase.wantError)
			}
		})
	}
}

func TestRevokeSelfRejectsMissingOrEmptyToken(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, testCase := range []struct {
		name    string
		content []byte
		create  bool
	}{
		{name: "missing"},
		{name: "empty", content: []byte(" \r\n"), create: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			configuration := &config.Config{ServerURL: "http://127.0.0.1:1", DataDir: t.TempDir()}
			if testCase.create {
				if err := os.WriteFile(filepath.Join(configuration.DataDir, "device_token"), testCase.content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := revokeSelf(configuration, logger); err == nil {
				t.Fatal("revokeSelf() accepted identity state without a usable token")
			}
		})
	}
}

func TestRevokeSelfNeverSendsAnUnreadableProtectedToken(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	configuration := &config.Config{ServerURL: server.URL, DataDir: t.TempDir()}
	protected := "dpapi:v1:" + base64.StdEncoding.EncodeToString([]byte("not a DPAPI blob"))
	if err := os.WriteFile(configuration.TokenPath(), []byte(protected), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := revokeSelf(configuration, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("revokeSelf() confirmed revocation with a protected token it could not read")
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("server received %d request(s), want none for an unreadable protected token", got)
	}
}

func TestRevokeSelfRejectsNetworkFailure(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serverURL := server.URL
	server.Close()

	configuration := &config.Config{ServerURL: serverURL, DataDir: t.TempDir()}
	if err := os.WriteFile(configuration.TokenPath(), []byte("dca_live_network_failure_test"), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := revokeSelf(configuration, logger); err == nil {
		t.Fatal("revokeSelf() accepted an unreachable server as confirmed revocation")
	}
}

func TestRevokeSelfConfiguredProxyWinsOverTheEnvironment(t *testing.T) {
	var environmentHits atomic.Int32
	environmentProxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		environmentHits.Add(1)
		writer.WriteHeader(http.StatusBadGateway)
	}))
	defer environmentProxy.Close()
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, environmentProxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var seen atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seen.Store(request.Method + " " + request.URL.String())
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()

	configuration := &config.Config{ServerURL: "http://dca-proxy-test.invalid", ProxyURL: proxy.URL, DataDir: t.TempDir()}
	if err := os.WriteFile(configuration.TokenPath(), []byte("dca_live_proxy_test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := revokeSelf(configuration, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatalf("revokeSelf through proxy_url: %v", err)
	}
	if want := "POST http://dca-proxy-test.invalid/api/v1/dca/revoke"; seen.Load() != want {
		t.Fatalf("configured proxy saw %v, want %q", seen.Load(), want)
	}
	if hits := environmentHits.Load(); hits != 0 {
		t.Fatalf("the environment proxy received %d requests", hits)
	}
}

func TestCloudTransportSettingsPinOnlyUnderStrictTLS(t *testing.T) {
	pins := []string{"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="}
	if proxyURL, got := cloudTransportSettings(&config.Config{ProxyURL: "http://proxy.example:3128", ServerSPKISHA256: pins}); proxyURL != "http://proxy.example:3128" || got != nil {
		t.Fatalf("without strict_tls = %q, %v; want the proxy and no pins", proxyURL, got)
	}
	if proxyURL, got := cloudTransportSettings(&config.Config{StrictTLS: true, ServerSPKISHA256: pins}); proxyURL != "" || !reflect.DeepEqual(got, pins) {
		t.Fatalf("with strict_tls = %q, %v; want no proxy and the pins", proxyURL, got)
	}
	if options := cloudClientOptions(&config.Config{}); len(options) != 3 {
		t.Fatalf("cloudClientOptions without extra options = %d options, want proxy, pins and the outbound ledger", len(options))
	}
}

func TestResolveConfigPathFindsTheInstalledConfig(t *testing.T) {
	installed := "/etc/printerms-agent/agent.json"
	exists := map[string]bool{installed: true}
	mayExist := func(path string) bool { return exists[path] }

	if got := resolveConfigPath("agent.json", false, installed, mayExist); got != installed {
		t.Fatalf("bare --activation-code on an installed server used %q", got)
	}
	if got := resolveConfigPath("/opt/custom.json", true, installed, mayExist); got != "/opt/custom.json" {
		t.Fatalf("explicit --config was overridden: %q", got)
	}
	if got := resolveConfigPath("agent.json", false, "", mayExist); got != "agent.json" {
		t.Fatalf("unknown platform changed config: %q", got)
	}
	if got := resolveConfigPath("agent.json", false, installed, func(string) bool { return false }); got != "agent.json" {
		t.Fatalf("machine without an installed config (environment-only) changed config: %q", got)
	}
	exists["agent.json"] = true
	if got := resolveConfigPath("agent.json", false, installed, mayExist); got != "agent.json" {
		t.Fatalf("a local agent.json must win: %q", got)
	}
}

func TestInstalledConfigPathPerPlatform(t *testing.T) {
	if got := installedConfigPath("linux", ""); got != "/etc/printerms-agent/agent.json" {
		t.Fatalf("linux=%q", got)
	}
	if got := installedConfigPath("darwin", ""); got != "/Library/Application Support/PrinterMS/Agent/agent.json" {
		t.Fatalf("darwin=%q", got)
	}
	if got := installedConfigPath("windows", `C:\Program Files`); got != filepath.Join(`C:\Program Files`, "PrinterMS", "Agent", "agent.json") {
		t.Fatalf("windows=%q", got)
	}
	if installedConfigPath("windows", "") != "" || installedConfigPath("plan9", "") != "" {
		t.Fatal("unknown install location must not guess a path")
	}
	dir := t.TempDir()
	if configMayExist(filepath.Join(dir, "missing.json")) {
		t.Fatal("missing file reported as existing")
	}
	present := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(present, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !configMayExist(present) {
		t.Fatal("existing file reported as missing")
	}
}

func TestEnglishActivationCommandOutput(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "en")
	cfg := &config.Config{DataDir: t.TempDir()}
	var output bytes.Buffer
	now := time.Now()
	if code := printActivationCode(cfg, &output, 0, func() time.Time { return now }, func(time.Duration) {}); code != 1 || !strings.Contains(output.String(), "No activation code is available yet") {
		t.Fatalf("timeout exit=%d output=%s", code, output.String())
	}
	output.Reset()
	if err := deviceauth.WriteStatus(cfg.ActivationStatusPath(), deviceauth.Status{State: deviceauth.StatusWaiting, UserCode: "ABCD-EFGH", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if code := printActivationCode(cfg, &output, 0, func() time.Time { return now }, func(time.Duration) {}); code != 0 || !strings.Contains(output.String(), "ACTIVATION CODE: ABCD-EFGH") || !strings.Contains(output.String(), "PRINTERMS_LANGUAGE=en") {
		t.Fatalf("code exit=%d output=%s", code, output.String())
	}
	output.Reset()
	if err := cfg.SaveToken("dca_local_test"); err != nil {
		t.Fatal(err)
	}
	if code := printActivationCode(cfg, &output, 0, func() time.Time { return now }, func(time.Duration) {}); code != 0 || !strings.Contains(output.String(), "The agent is activated.") {
		t.Fatalf("active exit=%d output=%s", code, output.String())
	}
	output.Reset()
	if err := printActivationExpired(&output); err != nil || !strings.Contains(output.String(), "files will be removed") || !strings.Contains(output.String(), "new installation invitation") {
		t.Fatalf("expiry output=%s err=%v", output.String(), err)
	}
}

func TestActivationCommandCatalogHasCompleteMatchingFormats(t *testing.T) {
	hu := reflect.ValueOf(activationCommandCatalog[displaylanguage.Hungarian])
	en := reflect.ValueOf(activationCommandCatalog[displaylanguage.English])
	for index := 0; index < hu.NumField(); index++ {
		original, translated := hu.Field(index).String(), en.Field(index).String()
		if original == "" || translated == "" || strings.Count(original, "%s") != strings.Count(translated, "%s") || strings.Count(original, "%v") != strings.Count(translated, "%v") {
			t.Fatalf("incomplete or mismatched %s", hu.Type().Field(index).Name)
		}
	}
}

func TestPrintActivationCodeFailsOnUnreadableToken(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	if err := os.MkdirAll(cfg.TokenPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if code := printActivationCode(cfg, &output, time.Minute, time.Now, func(time.Duration) {}); code != 1 ||
		!strings.Contains(output.String(), "cannot read the device token") {
		t.Fatalf("exit=%d output=%s", code, output.String())
	}
}
