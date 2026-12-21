package agentupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestDownloadCandidateStreamsExactBytesAndReusesOnlyVerifiedFile(t *testing.T) {
	body := bytes.Repeat([]byte("signed-agent-binary"), 1024)
	verified := verifiedDownloadManifest(t, body)
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.URL.Scheme != "https" || request.Header.Get("Accept-Encoding") != "identity" {
			t.Fatalf("unsafe request: %s Accept-Encoding=%q", request.URL, request.Header.Get("Accept-Encoding"))
		}
		return response(http.StatusOK, body, int64(len(body))), nil
	})}
	directory := filepath.Join(t.TempDir(), "candidates")

	path, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64", directory, nil)
	if err != nil {
		t.Fatalf("DownloadCandidate() error = %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, body) {
		t.Fatalf("candidate bytes = %d, %v", len(raw), err)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("candidate permissions = %v", info.Mode().Perm())
		}
	}
	reused, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64", directory, nil)
	if err != nil || reused != path || requests != 1 {
		t.Fatalf("idempotent DownloadCandidate() = %q, requests=%d, error=%v", reused, requests, err)
	}
}

func TestDownloadCandidateRejectsTransportAndIntegrityFailures(t *testing.T) {
	body := []byte("signed-agent-binary")
	verified := verifiedDownloadManifest(t, body)
	tests := []struct {
		name   string
		status int
		body   []byte
		length int64
		want   string
	}{
		{name: "redirect", status: http.StatusTemporaryRedirect, body: body, length: int64(len(body)), want: "status 307"},
		{name: "short content length", status: http.StatusOK, body: body, length: int64(len(body) - 1), want: "Content-Length"},
		{name: "short body", status: http.StatusOK, body: body[:len(body)-1], length: -1, want: "size"},
		{name: "long body", status: http.StatusOK, body: append(append([]byte(nil), body...), 'x'), length: -1, want: "size"},
		{name: "wrong digest", status: http.StatusOK, body: bytes.Repeat([]byte{'x'}, len(body)), length: int64(len(body)), want: "SHA-256"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return response(test.status, test.body, test.length), nil
			})}
			directory := filepath.Join(t.TempDir(), "candidates")
			path, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64", directory, nil)
			if err == nil || !strings.Contains(err.Error(), test.want) || path != "" {
				t.Fatalf("DownloadCandidate() = %q, %v; want %q", path, err, test.want)
			}
			entries, readErr := os.ReadDir(directory)
			if readErr != nil || len(entries) != 0 {
				t.Fatalf("partial candidates remain: %v, %v", entries, readErr)
			}
		})
	}
}

func TestDownloadCandidateFollowsReleaseAssetRedirect(t *testing.T) {
	body := bytes.Repeat([]byte("signed-agent-binary"), 512)
	verified := verifiedDownloadManifest(t, body)
	var hosts []string
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		hosts = append(hosts, request.URL.Host)
		if request.URL.Host == "updates.printerms.com" {
			redirect := response(http.StatusFound, nil, 0)
			redirect.Header.Set("Location", "https://release-assets.githubusercontent.com/github-production-release-asset/1?sp=r&sig=secret-token")
			return redirect, nil
		}
		if request.Header.Get("Accept-Encoding") != "identity" {
			t.Fatalf("redirected request lost Accept-Encoding: %q", request.Header.Get("Accept-Encoding"))
		}
		return response(http.StatusOK, body, int64(len(body))), nil
	})}
	path, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64", filepath.Join(t.TempDir(), "candidates"), nil)
	if err != nil {
		t.Fatalf("DownloadCandidate() error = %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, body) {
		t.Fatalf("candidate bytes = %d, %v", len(raw), err)
	}
	if len(hosts) != 2 || hosts[1] != "release-assets.githubusercontent.com" {
		t.Fatalf("request hosts = %v, want the origin then the asset CDN", hosts)
	}
}

func TestDownloadCandidateRefusesUnsafeRedirects(t *testing.T) {
	body := []byte("signed-agent-binary")
	verified := verifiedDownloadManifest(t, body)
	for name, location := range map[string]string{
		"plain http":          "http://release-assets.githubusercontent.com/asset?sig=secret-token",
		"other host":          "https://attacker.example.com/asset?sig=secret-token",
		"lookalike host":      "https://release-assets.githubusercontent.com.attacker.example/asset?sig=secret-token",
		"internal address":    "https://10.0.0.5/asset?sig=secret-token",
		"non-default port":    "https://release-assets.githubusercontent.com:8443/asset?sig=secret-token",
		"embedded credential": "https://user:pass@release-assets.githubusercontent.com/asset?sig=secret-token",
	} {
		t.Run(name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.URL.Host != "updates.printerms.com" {
					t.Fatalf("followed an unsafe redirect to %s", request.URL)
				}
				redirect := response(http.StatusFound, nil, 0)
				redirect.Header.Set("Location", location)
				return redirect, nil
			})}
			directory := filepath.Join(t.TempDir(), "candidates")
			path, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64", directory, nil)
			if err == nil || path != "" || !strings.Contains(err.Error(), "refusing update artifact redirect") {
				t.Fatalf("DownloadCandidate() = %q, %v; want a refused redirect", path, err)
			}
			if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "pass") {
				t.Fatalf("redirect error leaks the signed URL or credentials: %v", err)
			}
			if entries, readErr := os.ReadDir(directory); readErr != nil || len(entries) != 0 {
				t.Fatalf("partial candidates remain: %v, %v", entries, readErr)
			}
		})
	}

	t.Run("redirect loop", func(t *testing.T) {
		requests := 0
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			requests++
			redirect := response(http.StatusFound, nil, 0)
			redirect.Header.Set("Location", "https://release-assets.githubusercontent.com/asset")
			return redirect, nil
		})}
		_, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64", filepath.Join(t.TempDir(), "candidates"), nil)
		if err == nil || !strings.Contains(err.Error(), "stopped after") || requests != maxArtifactRedirects+1 {
			t.Fatalf("redirect loop: requests=%d err=%v", requests, err)
		}
	})
}

func TestDownloadCandidateOutlivesTheAPIClientTimeout(t *testing.T) {
	body := []byte("signed-agent-binary")
	verified := verifiedDownloadManifest(t, body)
	client := &http.Client{
		Timeout: time.Nanosecond,
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			time.Sleep(5 * time.Millisecond)
			if err := request.Context().Err(); err != nil {
				return nil, err
			}
			return response(http.StatusOK, body, int64(len(body))), nil
		}),
	}
	if _, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64", filepath.Join(t.TempDir(), "candidates"), nil); err != nil {
		t.Fatalf("download inherited the API client's timeout: %v", err)
	}
}

func TestDownloadCandidateRejectsUnsafeDirectoryAndUnsupportedRuntime(t *testing.T) {
	body := []byte("signed-agent-binary")
	verified := verifiedDownloadManifest(t, body)
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return response(http.StatusOK, body, int64(len(body))), nil
	})}
	directory := filepath.Join(t.TempDir(), "candidates")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if _, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64", directory, nil); err == nil || !strings.Contains(err.Error(), "broader") {
			t.Fatalf("broad directory error = %v", err)
		}
	}
	if _, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "freebsd", "amd64", filepath.Join(t.TempDir(), "safe"), nil); err == nil || !strings.Contains(err.Error(), "no artifact") {
		t.Fatalf("unsupported runtime error = %v", err)
	}
}

func verifiedDownloadManifest(t *testing.T, body []byte) *Verified {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	root, privateKeys := testRoot(t, 2, 2)
	manifest := validManifest(now, 1, "1.0.0")
	digest := sha256.Sum256(body)
	for index := range manifest.Artifacts {
		if manifest.Artifacts[index].Platform == "linux_amd64" {
			manifest.Artifacts[index].URL = "https://updates.printerms.com/releases/1.0.0/linux_amd64/printerms-agent"
			manifest.Artifacts[index].SHA256 = fmt.Sprintf("%x", digest[:])
			manifest.Artifacts[index].Size = int64(len(body))
		}
	}
	raw := signForTest(t, marshalManifest(t, manifest), privateKeys, "update-1", "update-2")
	verified, err := Verify(raw, root, now)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

func response(status int, body []byte, contentLength int64) *http.Response {
	return &http.Response{
		StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)),
		ContentLength: contentLength, Header: make(http.Header),
	}
}

func TestDownloadCandidateDefaultClientUsesTheCloudTransport(t *testing.T) {
	client := defaultArtifactClient()
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("default artifact transport = %T, want a dedicated *http.Transport", client.Transport)
	}
	if http.RoundTripper(transport) == http.DefaultTransport {
		t.Fatal("the default artifact client reuses http.DefaultTransport")
	}
	if transport.Proxy == nil || reflect.ValueOf(transport.Proxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("the default artifact client does not use the proxy environment like Go's default transport")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("TLS config = %+v, want TLS 1.2 minimum", transport.TLSClientConfig)
	}
	if transport.TLSClientConfig.VerifyConnection != nil {
		t.Fatal("the default artifact client pins a certificate")
	}
	if defaultArtifactClient().Transport == client.Transport {
		t.Fatal("default artifact clients share one transport")
	}
}

func TestDownloadCandidateFallsBackToTheAPIHost(t *testing.T) {
	body := []byte("signed-agent-binary")
	verified := verifiedDownloadManifest(t, body)
	fallback := func(ctx context.Context, version string, _ Artifact) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, "https://api.printerms.test/api/v1/dca/update-artifacts/v"+version+"/printerms-agent", nil)
	}
	for _, test := range []struct {
		name      string
		apiStatus int
		apiBody   []byte
		redirect  bool
		wantErr   bool
	}{
		{name: "fallback succeeds", apiStatus: http.StatusOK, apiBody: body},
		{name: "fallback fails too", apiStatus: http.StatusBadGateway, apiBody: body, wantErr: true},
		{name: "fallback redirect refused", apiStatus: http.StatusFound, redirect: true, wantErr: true},
		{name: "fallback wrong bytes", apiStatus: http.StatusOK, apiBody: []byte(strings.Repeat("x", len(body))), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var apiCalls int
			client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.URL.Host != "api.printerms.test" {
					return nil, &net.DNSError{Err: "no such host", Name: request.URL.Host}
				}
				apiCalls++
				if request.URL.Path != "/api/v1/dca/update-artifacts/v1.0.0/printerms-agent" {
					t.Fatalf("fallback path = %s", request.URL.Path)
				}
				resp := response(test.apiStatus, test.apiBody, -1)
				if test.redirect {
					resp.Header.Set("Location", "https://elsewhere.test/x")
				}
				return resp, nil
			})}
			path, err := DownloadCandidateWithFallback(context.Background(), client, verified, time.Now(), "linux", "amd64",
				filepath.Join(t.TempDir(), "candidates"), fallback)
			if apiCalls != 1 {
				t.Fatalf("API host called %d times", apiCalls)
			}
			if test.wantErr {
				if err == nil || path != "" || FailureDetail(err) != DetailDNS {
					t.Fatalf("got %q, %v (detail %q); want detail dns", path, err, FailureDetail(err))
				}
				return
			}
			if err != nil || path == "" {
				t.Fatalf("fallback download = %q, %v", path, err)
			}
		})
	}
}
