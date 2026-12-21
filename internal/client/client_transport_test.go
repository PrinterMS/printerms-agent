package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func transportOf(t *testing.T, c *Client) *http.Transport {
	t.Helper()
	transport, ok := c.http.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("client transport = %T, want a dedicated *http.Transport (not the process default)", c.http.Transport)
	}
	if transport == http.DefaultTransport {
		t.Fatal("client reuses http.DefaultTransport, which reads the proxy environment")
	}
	if transport.TLSClientConfig == nil {
		t.Fatal("client transport has no TLSClientConfig")
	}
	return transport
}

func setProxyEnvironment(t *testing.T, proxyURL string) {
	t.Helper()
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, proxyURL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
}

func countingProxy(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	return proxy, &hits
}

func usesEnvironmentProxy(transport *http.Transport) bool {
	return transport.Proxy != nil && reflect.ValueOf(transport.Proxy).Pointer() == reflect.ValueOf(http.ProxyFromEnvironment).Pointer()
}

func TestNewUsesTheProxyEnvironmentByDefault(t *testing.T) {
	for name, options := range map[string][]Option{
		"no option":       nil,
		"empty proxy_url": {WithProxyURL("")},
		"blank proxy_url": {WithProxyURL("  ")},
		"empty pins":      {WithSPKIPins(nil)},
	} {
		if !usesEnvironmentProxy(transportOf(t, New("https://api.printerms.com", "1.0.0", options...))) {
			t.Fatalf("%s: the client does not use http.ProxyFromEnvironment", name)
		}
	}
}

func TestStrictTLSClientIgnoresTheProxyEnvironment(t *testing.T) {
	proxy, hits := countingProxy(t)
	setProxyEnvironment(t, proxy.URL)

	for name, options := range map[string][]Option{
		"pins":                  {WithSPKIPins([]string{"pin"})},
		"pins, empty proxy_url": {WithProxyURL(""), WithSPKIPins([]string{"pin"})},
	} {
		c := New("http://dca-proxy-test.invalid:8080", "1.0.0", options...)
		if transport := transportOf(t, c); transport.Proxy != nil {
			t.Fatalf("%s: strict_tls client without proxy_url has a proxy function; want a direct connection", name)
		}
		if _, err := c.Enroll(context.Background(), "CODE", "host"); err == nil {
			t.Fatalf("%s: Enroll to an unresolvable host succeeded", name)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("the environment proxy received %d requests under strict_tls, want 0", got)
	}
}

func TestWithProxyURLWinsOverTheProxyEnvironment(t *testing.T) {
	for name, extra := range map[string][]Option{
		"without strict_tls": nil,
		"with strict_tls":    {WithSPKIPins([]string{"pin"})},
	} {
		t.Run(name, func(t *testing.T) {
			var seen atomic.Value
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen.Store(r.Method + " " + r.URL.String())
				_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: "a1", Token: "dca_live_tok", TokenPrefix: "dca_live_to"})
			}))
			t.Cleanup(proxy.Close)
			environmentProxy, environmentHits := countingProxy(t)
			setProxyEnvironment(t, environmentProxy.URL)

			c := New("http://dca-proxy-test.invalid:8080", "1.0.0", append([]Option{WithProxyURL(proxy.URL)}, extra...)...)
			transport := transportOf(t, c)
			if usesEnvironmentProxy(transport) {
				t.Fatal("an explicit proxy_url still uses http.ProxyFromEnvironment")
			}
			request, err := http.NewRequest(http.MethodGet, "https://api.printerms.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := transport.Proxy(request)
			if err != nil || got == nil || got.String() != proxy.URL {
				t.Fatalf("Proxy() = %v, %v; want %s", got, err, proxy.URL)
			}

			response, err := c.Enroll(context.Background(), "CODE", "host")
			if err != nil || response.AgentID != "a1" {
				t.Fatalf("Enroll through the configured proxy = %+v, %v", response, err)
			}
			if want := "POST http://dca-proxy-test.invalid:8080/api/v1/dca/enroll"; seen.Load() != want {
				t.Fatalf("proxy saw %v, want %q", seen.Load(), want)
			}
			if hits := environmentHits.Load(); hits != 0 {
				t.Fatalf("the environment proxy received %d requests next to an explicit proxy_url", hits)
			}
		})
	}
}

const (
	proxyChildModeEnvironment     = "PRINTERMS_TEST_PROXY_CHILD_MODE"
	proxyChildExplicitEnvironment = "PRINTERMS_TEST_PROXY_CHILD_EXPLICIT"
	proxyChildServerURL           = "https://dca-proxy-test.invalid"
	proxyChildConnectTarget       = "dca-proxy-test.invalid:443"
)

func TestProxyEnvironmentChild(t *testing.T) {
	mode := os.Getenv(proxyChildModeEnvironment)
	if mode == "" {
		t.Skip("runs only as the child process of TestProxyEnvironmentRuleEndToEnd")
	}
	explicit := os.Getenv(proxyChildExplicitEnvironment)
	options := map[string][]Option{
		"default":         nil,
		"strict":          {WithSPKIPins([]string{"pin"})},
		"explicit":        {WithProxyURL(explicit)},
		"explicit-strict": {WithProxyURL(explicit), WithSPKIPins([]string{"pin"})},
	}
	selected, ok := options[mode]
	if !ok {
		t.Fatalf("unknown child mode %q", mode)
	}
	_, err := New(proxyChildServerURL, "1.0.0", selected...).Enroll(context.Background(), "CODE", "host")
	t.Logf("Enroll in mode %s: %v", mode, err)
	if err == nil {
		t.Fatal("Enroll to an unresolvable host succeeded")
	}
}

func connectRecorder(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var targets []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		targets = append(targets, r.Method+" "+r.Host)
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(server.Close)
	return server, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), targets...)
	}
}

// ADR-0098
func TestProxyEnvironmentRuleEndToEnd(t *testing.T) {
	if os.Getenv(proxyChildModeEnvironment) != "" {
		t.Skip("child process")
	}
	want := []string{"CONNECT " + proxyChildConnectTarget}
	for _, test := range []struct {
		name, mode, noProxy   string
		environment, explicit []string
	}{
		{name: "default honours HTTPS_PROXY", mode: "default", environment: want},
		{name: "default honours NO_PROXY", mode: "default", noProxy: "dca-proxy-test.invalid"},
		{name: "strict_tls ignores the environment", mode: "strict"},
		{name: "proxy_url wins", mode: "explicit", explicit: want},
		{name: "proxy_url wins under strict_tls", mode: "explicit-strict", explicit: want},
	} {
		t.Run(test.name, func(t *testing.T) {
			environmentProxy, environmentTargets := connectRecorder(t)
			explicitProxy, explicitTargets := connectRecorder(t)

			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProxyEnvironmentChild$", "-test.v")
			child.Env = append(withoutProxyEnvironment(os.Environ()),
				"HTTPS_PROXY="+environmentProxy.URL,
				"NO_PROXY="+test.noProxy,
				proxyChildModeEnvironment+"="+test.mode,
				proxyChildExplicitEnvironment+"="+explicitProxy.URL,
			)
			output, err := child.CombinedOutput()
			if err != nil {
				t.Fatalf("child process: %v\n%s", err, output)
			}
			if !strings.Contains(string(output), "Enroll in mode "+test.mode) {
				t.Fatalf("child process did not run the request:\n%s", output)
			}
			if got := environmentTargets(); !reflect.DeepEqual(got, test.environment) {
				t.Fatalf("environment proxy saw %q, want %q\n%s", got, test.environment, output)
			}
			if got := explicitTargets(); !reflect.DeepEqual(got, test.explicit) {
				t.Fatalf("proxy_url saw %q, want %q\n%s", got, test.explicit, output)
			}
		})
	}
}

func withoutProxyEnvironment(environment []string) []string {
	drop := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true, "REQUEST_METHOD": true,
		proxyChildModeEnvironment: true, proxyChildExplicitEnvironment: true,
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

func TestClientRequiresTLS12AndKeepsTheRequestTimeout(t *testing.T) {
	c := New("https://api.printerms.com", "1.0.0")
	if got := transportOf(t, c).TLSClientConfig.MinVersion; got < tls.VersionTLS12 {
		t.Fatalf("TLS MinVersion = %#x, want at least TLS 1.2", got)
	}
	if c.http.Timeout != 30*time.Second {
		t.Fatalf("request timeout = %s, want 30s", c.http.Timeout)
	}
	if c.http.CheckRedirect == nil {
		t.Fatal("client has no CheckRedirect, so it follows redirects")
	}
}

func TestClientRefusesRedirects(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var targetHits atomic.Int32
			var leakedAuthorization atomic.Value
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				leakedAuthorization.Store(r.Header.Get("Authorization"))
				_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: "redirected", Token: "stolen"})
			}))
			t.Cleanup(target.Close)
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+"/internal", status)
			}))
			t.Cleanup(origin.Close)

			c := New(origin.URL, "1.0.0", WithToken("dca_live_secret"))
			if resp, err := c.Enroll(context.Background(), "CODE", "host"); err == nil || resp.AgentID != "" {
				t.Fatalf("Enroll followed a %d redirect: %+v, %v", status, resp, err)
			} else if errors.Is(err, ErrUnauthorized) {
				t.Fatalf("a redirect must not read as a rejected token: %v", err)
			}
			if _, err := c.FetchConfig(context.Background()); err == nil {
				t.Fatalf("FetchConfig followed a %d redirect", status)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("redirect target received %d requests (Authorization %v), want 0", got, leakedAuthorization.Load())
			}
		})
	}
}

type testIdentity struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

func newTestCertificate(t *testing.T, parent *testIdentity, isCA bool, dnsNames ...string) testIdentity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "pin-test " + strings.Join(dnsNames, ",")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dnsNames,
		BasicConstraintsValid: true,
	}
	if isCA {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		template.Subject.CommonName = "pin-test CA"
	}
	signer, signerKey := template, key
	if parent != nil {
		signer, signerKey = parent.certificate, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testIdentity{certificate: parsed, key: key}
}

func spkiPin(certificate *x509.Certificate) string {
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(digest[:])
}

type tlsHost struct {
	server *httptest.Server
	hits   atomic.Int32
}

func startTLSHost(t *testing.T, handler http.HandlerFunc, chain ...testIdentity) *tlsHost {
	t.Helper()
	host := &tlsHost{}
	certificate := tls.Certificate{PrivateKey: chain[0].key}
	for _, identity := range chain {
		certificate.Certificate = append(certificate.Certificate, identity.certificate.Raw)
	}
	host.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host.hits.Add(1)
		handler(w, r)
	}))
	host.server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	host.server.Config.ErrorLog = nil
	host.server.StartTLS()
	t.Cleanup(host.server.Close)
	return host
}

func routeHosts(t *testing.T, c *Client, roots []testIdentity, routes map[string]*tlsHost) {
	t.Helper()
	pool := x509.NewCertPool()
	for _, root := range roots {
		pool.AddCert(root.certificate)
	}
	transport := transportOf(t, c)
	transport.TLSClientConfig.RootCAs = pool
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		target, ok := routes[host]
		if !ok {
			return nil, fmt.Errorf("test dialer: unexpected host %q", host)
		}
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, target.server.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
}

func enrollOK(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: "a1", Token: "dca_live_tok", TokenPrefix: "dca_live_to"})
}

func TestSPKIPinsAcceptTheServerKey(t *testing.T) {
	api := newTestCertificate(t, nil, false, "api.printerms.com")
	host := startTLSHost(t, enrollOK, api)

	c := New("https://api.printerms.com", "1.0.0", WithSPKIPins([]string{spkiPin(api.certificate)}))
	routeHosts(t, c, []testIdentity{api}, map[string]*tlsHost{"api.printerms.com": host})
	resp, err := c.Enroll(context.Background(), "CODE", "host")
	if err != nil || resp.AgentID != "a1" {
		t.Fatalf("Enroll with a matching pin = %+v, %v", resp, err)
	}
}

func TestSPKIPinsAcceptAnyPinInTheList(t *testing.T) {
	api := newTestCertificate(t, nil, false, "api.printerms.com")
	spare := newTestCertificate(t, nil, false, "spare.printerms.com")
	host := startTLSHost(t, enrollOK, api)

	c := New("https://api.printerms.com", "1.0.0", WithSPKIPins([]string{spkiPin(spare.certificate), spkiPin(api.certificate)}))
	routeHosts(t, c, []testIdentity{api}, map[string]*tlsHost{"api.printerms.com": host})
	if _, err := c.Enroll(context.Background(), "CODE", "host"); err != nil {
		t.Fatalf("Enroll with the second pin matching: %v", err)
	}
}

func TestSPKIPinsAcceptAKeyAnywhereInTheChain(t *testing.T) {
	authority := newTestCertificate(t, nil, true)
	leaf := newTestCertificate(t, &authority, false, "api.printerms.com")
	host := startTLSHost(t, enrollOK, leaf, authority)

	c := New("https://api.printerms.com", "1.0.0", WithSPKIPins([]string{spkiPin(authority.certificate)}))
	routeHosts(t, c, []testIdentity{authority}, map[string]*tlsHost{"api.printerms.com": host})
	if _, err := c.Enroll(context.Background(), "CODE", "host"); err != nil {
		t.Fatalf("Enroll with the issuing CA key pinned: %v", err)
	}
}

func TestSPKIPinMismatchRefusesTheServerHost(t *testing.T) {
	api := newTestCertificate(t, nil, false, "api.printerms.com")
	other := newTestCertificate(t, nil, false, "other.printerms.com")
	host := startTLSHost(t, enrollOK, api)

	c := New("https://api.printerms.com", "1.0.0", WithToken("dca_live_secret"), WithSPKIPins([]string{spkiPin(other.certificate)}))
	routeHosts(t, c, []testIdentity{api}, map[string]*tlsHost{"api.printerms.com": host})
	resp, err := c.Enroll(context.Background(), "CODE", "host")
	if err == nil || resp.AgentID != "" {
		t.Fatalf("Enroll with a mismatching pin = %+v, %v; want a refused connection", resp, err)
	}
	if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrRejected) {
		t.Fatalf("a pin failure must be a transport error, not a server verdict: %v", err)
	}
	if _, err := c.FetchConfig(context.Background()); err == nil {
		t.Fatal("FetchConfig connected despite a pin mismatch")
	}
	if got := host.hits.Load(); got != 0 {
		t.Fatalf("the server handler ran %d times after a failed pin check; the request must never be sent", got)
	}
}

func TestSPKIPinsDoNotReplaceChainVerification(t *testing.T) {
	api := newTestCertificate(t, nil, false, "api.printerms.com")
	host := startTLSHost(t, enrollOK, api)

	c := New("https://api.printerms.com", "1.0.0", WithSPKIPins([]string{spkiPin(api.certificate)}))
	routeHosts(t, c, nil, map[string]*tlsHost{"api.printerms.com": host})
	if _, err := c.Enroll(context.Background(), "CODE", "host"); err == nil {
		t.Fatal("an untrusted certificate was accepted because its key was pinned")
	}
	if got := host.hits.Load(); got != 0 {
		t.Fatalf("the server handler ran %d times for an untrusted certificate", got)
	}
}

func TestWithoutPinsOnlyTheChainIsVerified(t *testing.T) {
	api := newTestCertificate(t, nil, false, "api.printerms.com")
	host := startTLSHost(t, enrollOK, api)

	for name, option := range map[string]Option{
		"no option":  func(*Client) {},
		"empty pins": WithSPKIPins(nil),
	} {
		t.Run(name, func(t *testing.T) {
			c := New("https://api.printerms.com", "1.0.0", option)
			routeHosts(t, c, []testIdentity{api}, map[string]*tlsHost{"api.printerms.com": host})
			if _, err := c.Enroll(context.Background(), "CODE", "host"); err != nil {
				t.Fatalf("Enroll without pins: %v", err)
			}
		})
	}
}

func TestSPKIPinsIgnoreTheArtifactHost(t *testing.T) {
	api := newTestCertificate(t, nil, false, "api.printerms.com")
	updates := newTestCertificate(t, nil, false, "updates.printerms.com")
	apiHost := startTLSHost(t, enrollOK, api)

	body := []byte("signed-agent-binary-for-pin-test")
	artifactHost := startTLSHost(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write(body)
	}, updates)

	verified := verifiedArtifactManifest(t, "https://updates.printerms.com/releases/1.0.0/"+runtimePlatform()+"/printerms-agent", body)

	c := New("https://api.printerms.com", "1.0.0", WithSPKIPins([]string{spkiPin(api.certificate)}))
	routeHosts(t, c, []testIdentity{api, updates}, map[string]*tlsHost{
		"api.printerms.com":     apiHost,
		"updates.printerms.com": artifactHost,
	})

	if _, err := c.Enroll(context.Background(), "CODE", "host"); err != nil {
		t.Fatalf("server host with its pin: %v", err)
	}
	directory := filepath.Join(t.TempDir(), "candidates")
	goos, goarch := platformParts()
	path, err := c.DownloadUpdateCandidate(context.Background(), verified, time.Now(), goos, goarch, directory)
	if err != nil {
		t.Fatalf("artifact download under strict_tls from a host with a different certificate: %v", err)
	}
	if raw, readErr := os.ReadFile(path); readErr != nil || string(raw) != string(body) {
		t.Fatalf("candidate = %q, %v", raw, readErr)
	}
	if artifactHost.hits.Load() != 1 {
		t.Fatalf("artifact host requests = %d, want 1", artifactHost.hits.Load())
	}
}

func TestSPKIPinsStillGuardTheServerHostWhenArtifactsWork(t *testing.T) {
	api := newTestCertificate(t, nil, false, "api.printerms.com")
	other := newTestCertificate(t, nil, false, "other.printerms.com")
	updates := newTestCertificate(t, nil, false, "updates.printerms.com")
	apiHost := startTLSHost(t, enrollOK, api)
	artifactHost := startTLSHost(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("x")) }, updates)

	c := New("https://api.printerms.com", "1.0.0", WithSPKIPins([]string{spkiPin(other.certificate)}))
	routeHosts(t, c, []testIdentity{api, updates}, map[string]*tlsHost{
		"api.printerms.com":     apiHost,
		"updates.printerms.com": artifactHost,
	})
	if _, err := c.Enroll(context.Background(), "CODE", "host"); err == nil {
		t.Fatal("server host accepted despite a pin mismatch")
	}
	request, err := http.NewRequest(http.MethodGet, "https://updates.printerms.com/file", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := c.http.Do(request)
	if err != nil {
		t.Fatalf("artifact host with a different certificate refused under strict_tls: %v", err)
	}
	_ = response.Body.Close()
}

func TestSPKIPinHostComparisonIsOnTheServerURLHost(t *testing.T) {
	api := newTestCertificate(t, nil, false, "api.printerms.com")
	other := newTestCertificate(t, nil, false, "other.printerms.com")
	host := startTLSHost(t, enrollOK, api)

	c := New("https://api.printerms.com:8443/", "1.0.0", WithSPKIPins([]string{spkiPin(other.certificate)}))
	routeHosts(t, c, []testIdentity{api}, map[string]*tlsHost{"api.printerms.com": host})
	if _, err := c.Enroll(context.Background(), "CODE", "host"); err == nil {
		t.Fatal("pin mismatch ignored for a server_url with a port and a trailing slash")
	}
}

func platformParts() (string, string) { return runtime.GOOS, runtime.GOARCH }

func runtimePlatform() string { return runtime.GOOS + "_" + runtime.GOARCH }

func verifiedArtifactManifest(t *testing.T, artifactURL string, body []byte) *agentupdate.Verified {
	t.Helper()
	publicKeys := map[string]ed25519.PublicKey{}
	signers := make([]agentupdate.PrivateSigner, 0, 2)
	for _, id := range []string{"update-1", "update-2"} {
		public, private, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		publicKeys[id] = public
		signers = append(signers, agentupdate.PrivateSigner{KeyID: id, PrivateKey: private})
	}
	encodedRoot, err := agentupdate.EncodeTrustRoot(2, publicKeys, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := agentupdate.ParseTrustRoot(encodedRoot)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	digest := sha256.Sum256(body)
	artifacts := make([]agentupdate.Artifact, 0, 5)
	for _, platform := range []string{"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"} {
		artifact := agentupdate.Artifact{
			Platform: platform,
			URL:      "https://updates.printerms.com/releases/1.0.0/" + platform + "/printerms-agent",
			SHA256:   strings.Repeat("a", 64),
			Size:     10_000_000,
		}
		if platform == runtimePlatform() {
			artifact.URL = artifactURL
			artifact.SHA256 = fmt.Sprintf("%x", digest[:])
			artifact.Size = int64(len(body))
		}
		artifacts = append(artifacts, artifact)
	}
	payload, err := json.Marshal(agentupdate.Manifest{
		SchemaVersion: 1, Sequence: 1, Version: "1.0.0", MinimumSupportedVersion: "0.1.0",
		IssuedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
		Artifacts: artifacts,
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := agentupdate.Sign(payload, signers, now, root)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := agentupdate.Verify(envelope, root, now)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}
