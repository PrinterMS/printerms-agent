//go:build windows

package windowsinstaller

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRevokeIdentitySourcesRequiresServerConfirmation(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name       string
		statusCode int
		wantError  bool
	}{
		{name: "confirmed", statusCode: http.StatusNoContent},
		{name: "already revoked", statusCode: http.StatusUnauthorized},
		{name: "server unavailable", statusCode: http.StatusServiceUnavailable, wantError: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			token := "dca_live_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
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

			dataDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dataDir, "device_token"), []byte(token), 0o600); err != nil {
				t.Fatal(err)
			}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			source := newIdentitySource(dataDir, "", newIdentityProvenance(ReleaseChannelDevelopment, server.URL))
			_, err := revokeIdentitySources(context.Background(), logger, []identitySource{source}, "", false)
			if (err != nil) != testCase.wantError {
				t.Fatalf("revokeIdentitySources() error = %v, wantError = %v", err, testCase.wantError)
			}
		})
	}
}

func TestRevokeIdentitySourcesRejectsUnreadableIdentityState(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "device_token"), []byte("not-a-device-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	source := newIdentitySource(dataDir, "", newIdentityProvenance(ReleaseChannelProduction, "https://api.printerms.com"))
	if _, err := revokeIdentitySources(context.Background(), logger, []identitySource{source}, "", false); err == nil {
		t.Fatal("malformed local identity did not stop destructive uninstall")
	}
}

func TestRevokeIdentitySourcesNeverFallsBackToAnotherEndpoint(t *testing.T) {
	t.Parallel()

	token := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 7))
	correctCalls := 0
	correctServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		correctCalls++
		writer.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer correctServer.Close()
	wrongCalls := 0
	wrongServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		wrongCalls++
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer wrongServer.Close()

	dataDir := t.TempDir()
	tokenPath := filepath.Join(dataDir, "device_token")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	source := newIdentitySource(dataDir, "", newIdentityProvenance(ReleaseChannelDevelopment, correctServer.URL))
	if _, err := revokeIdentitySources(context.Background(), logger, []identitySource{source}, "", true); err == nil {
		t.Fatal("correct provenance endpoint failure was hidden by another endpoint")
	}
	if correctCalls != 1 || wrongCalls != 0 {
		t.Fatalf("endpoint calls: correct=%d wrong=%d (wrong endpoint %s)", correctCalls, wrongCalls, wrongServer.URL)
	}
	if _, err := os.Stat(tokenPath); err != nil {
		t.Fatalf("local token was removed without revocation confirmation: %v", err)
	}
}

func TestRevokeIdentitySourcesFailsClosedWithoutProvenance(t *testing.T) {
	t.Parallel()

	token := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 9))
	dataDir := t.TempDir()
	tokenPath := filepath.Join(dataDir, "device_token")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := revokeIdentitySources(context.Background(), logger, []identitySource{{DataDir: dataDir}}, "", true); err == nil {
		t.Fatal("identity without provenance was accepted")
	}
	if _, err := os.Stat(tokenPath); err != nil {
		t.Fatalf("local token was removed despite invalid provenance: %v", err)
	}
}

func TestRevokeIdentitySourcesDoesNotRevokeMatchingIdentity(t *testing.T) {
	t.Parallel()

	token := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 11))
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls++
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	dataDir := t.TempDir()
	tokenPath := filepath.Join(dataDir, "device_token")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	source := newIdentitySource(dataDir, t.TempDir(), newIdentityProvenance(ReleaseChannelDevelopment, server.URL))
	if _, err := revokeIdentitySources(context.Background(), logger, []identitySource{source}, token, true); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("matching identity was revoked %d time(s)", calls)
	}
	if _, err := os.Stat(tokenPath); err != nil {
		t.Fatalf("matching identity token was removed: %v", err)
	}
}

func TestInstalledSetupRemovalKeepsRetryBoundaryUntilFinalStep(t *testing.T) {
	t.Parallel()

	installDir := t.TempDir()
	setupPath := filepath.Join(installDir, SetupExecutableName)
	payloadPath := filepath.Join(installDir, AgentExecutableName)
	if err := os.WriteFile(setupPath, []byte("setup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payloadPath, []byte("agent"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeInstalledPayloadKeepingSetup(installDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(setupPath); err != nil {
		t.Fatalf("retry setup was removed before Apps & Features cleanup: %v", err)
	}
	if _, err := os.Stat(payloadPath); !os.IsNotExist(err) {
		t.Fatalf("agent payload survived cleanup: %v", err)
	}
	if err := removeInstalledSetupAndDirectory(installDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Fatalf("install directory survived final cleanup: %v", err)
	}
}
