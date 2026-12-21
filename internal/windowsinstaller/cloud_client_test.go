package windowsinstaller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
)

func setProxyEnvironment(t *testing.T, proxyURL string) {
	t.Helper()
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, proxyURL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
}

func TestSetupClientDCAProxyURLWinsOverTheEnvironment(t *testing.T) {
	var environmentHits atomic.Int32
	environmentProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		environmentHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(environmentProxy.Close)
	setProxyEnvironment(t, environmentProxy.URL)

	var seen atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Method + " " + r.URL.String())
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(proxy.Close)
	t.Setenv(setupProxyURLEnvironment, " "+proxy.URL+" ")

	apiClient := client.New("http://dca-setup-proxy-test.invalid", "setup-test", setupClientOptions(client.WithToken("dca_live_setup"))...)
	if err := apiClient.Revoke(context.Background()); err != nil {
		t.Fatalf("Revoke through DCA_PROXY_URL: %v", err)
	}
	if want := "POST http://dca-setup-proxy-test.invalid/api/v1/dca/revoke"; seen.Load() != want {
		t.Fatalf("DCA_PROXY_URL proxy saw %v, want %q", seen.Load(), want)
	}
	if hits := environmentHits.Load(); hits != 0 {
		t.Fatalf("the standard proxy environment received %d requests next to DCA_PROXY_URL", hits)
	}
}

// ADR-0123
const setupProxyChildEnvironment = "PRINTERMS_TEST_SETUP_PROXY_CHILD"

func TestSetupClientEnvironmentProxyChild(t *testing.T) {
	if os.Getenv(setupProxyChildEnvironment) == "" {
		t.Skip("runs only as the child process of TestSetupClientWithoutDCAProxyURLUsesTheEnvironmentProxy")
	}
	if setupProxyURL() != "" {
		t.Fatalf("setupProxyURL() = %q, want empty", setupProxyURL())
	}
	apiClient := client.New("http://dca-setup-proxy-test.invalid", "setup-test", setupClientOptions(client.WithToken("dca_live_setup"))...)
	t.Logf("Revoke without DCA_PROXY_URL: %v", apiClient.Revoke(context.Background()))
}

func TestSetupClientWithoutDCAProxyURLUsesTheEnvironmentProxy(t *testing.T) {
	if os.Getenv(setupProxyChildEnvironment) != "" {
		t.Skip("child process")
	}
	var seen atomic.Value
	environmentProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Method + " " + r.URL.String())
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(environmentProxy.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSetupClientEnvironmentProxyChild$", "-test.v")
	child.Env = append(withoutProxyEnvironment(os.Environ()),
		"HTTP_PROXY="+environmentProxy.URL,
		"NO_PROXY=",
		setupProxyChildEnvironment+"=1",
	)
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("child process: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "Revoke without DCA_PROXY_URL: <nil>") {
		t.Fatalf("Setup revocation did not succeed through the environment proxy:\n%s", output)
	}
	if want := "POST http://dca-setup-proxy-test.invalid/api/v1/dca/revoke"; seen.Load() != want {
		t.Fatalf("environment proxy saw %v, want %q\n%s", seen.Load(), want, output)
	}
}

func withoutProxyEnvironment(environment []string) []string {
	drop := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true, "REQUEST_METHOD": true,
		setupProxyURLEnvironment: true, setupProxyChildEnvironment: true,
	}
	kept := make([]string, 0, len(environment))
	for _, entry := range environment {
		name, _, _ := strings.Cut(entry, "=")
		if !drop[strings.ToUpper(name)] {
			kept = append(kept, entry)
		}
	}
	return kept
}
