package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestLoadExampleConfig(t *testing.T) {
	cfg, err := Load("../../agent.example.json")
	if err != nil {
		t.Fatalf("Load example: %v", err)
	}
	if cfg.ServerURL != "https://api.printerms.com" {
		t.Errorf("server_url = %q", cfg.ServerURL)
	}
	if cfg.Intervals.CountersMinutes != 1440 || cfg.Intervals.HeartbeatMinutes != 5 {
		t.Errorf("intervals = %+v", cfg.Intervals)
	}
	if cfg.Discovery.Concurrency != defaultConcurrency {
		t.Errorf("concurrency = %d", cfg.Discovery.Concurrency)
	}
	if cfg.Discovery.ProbeDelayMs != defaultProbeDelayMs {
		t.Errorf("probe_delay_ms = %d, want default pacing", cfg.Discovery.ProbeDelayMs)
	}
}

func TestLoadFillsDefaultsForAMinimalFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "min.json")
	if err := os.WriteFile(path, []byte(`{"server_url":"https://api.printerms.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.SNMP.Communities) != 1 || cfg.SNMP.Communities[0] != "public" {
		t.Errorf("default community = %v", cfg.SNMP.Communities)
	}
	if cfg.SNMP.MinVersion != "v1" || cfg.SNMP.AllowWeakV3Crypto {
		t.Errorf("snmp defaults = min_version %q, allow_weak_v3_crypto %v", cfg.SNMP.MinVersion, cfg.SNMP.AllowWeakV3Crypto)
	}
	if cfg.SNMPV3Missing() {
		t.Error("SNMPV3Missing() = true for the default v1 minimum")
	}
	if cfg.SNMP.TimeoutSeconds != 2 || cfg.Intervals.SuppliesMinutes != 1440 {
		t.Errorf("defaults not applied: %+v", cfg)
	}
}

func TestLoadStripsUTF8BOM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bom.json")
	body := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"server_url":"https://api.printerms.com"}`)...)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load with BOM: %v", err)
	}
	if cfg.ServerURL != "https://api.printerms.com" {
		t.Errorf("server_url = %q", cfg.ServerURL)
	}
}

func TestLoadRunsFromTheEnvironmentWithoutAFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope", "agent.json")
	if _, err := Load(missing); err == nil {
		t.Fatal("missing file without DCA_SERVER_URL must be an error")
	}
	t.Setenv("DCA_SERVER_URL", "https://api.printerms.com")
	t.Setenv("DCA_ENROLLMENT_CODE", "CODE123")
	t.Setenv("DCA_INSTALL_TICKET", "dca_install_private")
	t.Setenv("DCA_DATA_DIR", t.TempDir())
	t.Setenv("DCA_TIMEZONE", "Europe/Budapest")
	cfg, err := Load(missing)
	if err != nil {
		t.Fatalf("env-only Load: %v", err)
	}
	if cfg.ServerURL != "https://api.printerms.com" || cfg.EnrollmentCode != "CODE123" {
		t.Errorf("env-only config = %+v", cfg)
	}
	if cfg.InstallationTicket != "dca_install_private" {
		t.Errorf("installation ticket env override = %q", cfg.InstallationTicket)
	}
	if cfg.Intervals.Timezone != "Europe/Budapest" {
		t.Errorf("timezone env override = %q", cfg.Intervals.Timezone)
	}
	if cfg.SNMP.TimeoutSeconds != 2 {
		t.Errorf("defaults not applied in env-only mode")
	}
}

func TestEnrollmentCodeTrimmed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.json")
	_ = os.WriteFile(path, []byte(`{"server_url":"https://api.printerms.com","enrollment_code":" CODE123\n"}`), 0o600)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.EnrollmentCode != "CODE123" {
		t.Errorf("enrollment_code = %q, want trimmed", cfg.EnrollmentCode)
	}
}

func TestValidateRejectsBadURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(path, []byte(`{"server_url":"ftp://x"}`), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("expected validation error for non-http url")
	}
}

func TestServerURLTransportPolicy(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{name: "production https", url: "https://api.printerms.com"},
		{name: "localhost development", url: "http://localhost:8080"},
		{name: "IPv4 loopback development", url: "http://127.0.0.1:8080"},
		{name: "IPv6 loopback development", url: "http://[::1]:8080"},
		{name: "private LAN HTTP", url: "http://192.168.1.10:8080", wantErr: true},
		{name: "public HTTP", url: "http://api.printerms.com", wantErr: true},
		{name: "HTTP credentials", url: "http://user:password@localhost:8080", wantErr: true},
		{name: "HTTPS query", url: "https://api.printerms.com?tenant=other", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "agent.json")
			body := fmt.Sprintf(`{"server_url":%q}`, test.url)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			_, err := Load(path)
			if (err != nil) != test.wantErr {
				t.Fatalf("Load() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestServerURLFromTheEnvironmentWinsOverTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.json")
	_ = os.WriteFile(path, []byte(`{"server_url":"https://config-value.printerms.com"}`), 0o600)
	t.Setenv("DCA_SERVER_URL", "https://env-value.printerms.com")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ServerURL != "https://env-value.printerms.com" {
		t.Fatalf("env override failed: %q", cfg.ServerURL)
	}
}

func TestUpdateModePolicy(t *testing.T) {
	if got := (&Config{}).UpdateMode(); got != UpdateModeApproval {
		t.Fatalf("default update mode = %q, want %q", got, UpdateModeApproval)
	}
	container := &Config{RuntimeMode: "container", Updates: UpdateConfig{Mode: UpdateModeAutomatic}}
	if got := container.UpdateMode(); got != UpdateModeManaged || container.AllowsManagedUpdates() {
		t.Fatalf("container update mode = %q, automatic updates must be disabled", got)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(path, []byte(`{"server_url":"https://api.printerms.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DCA_UPDATE_MODE", "managed")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.UpdateMode() != UpdateModeManaged || cfg.AllowsManagedUpdates() {
		t.Fatalf("environment update policy was not applied: %+v", cfg.Updates)
	}
}

func TestUpdateModeRejectsInvalidValue(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(path, []byte(`{"server_url":"https://api.printerms.com","updates":{"mode":"force"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "updates.mode") {
		t.Fatalf("Load() error = %v, want update mode validation failure", err)
	}
}

func TestUpdateModeEmptyMeansApprovalAndTheModesGateInstallingAndApproval(t *testing.T) {
	if UpdateModeApproval != "approval" {
		t.Fatalf("UpdateModeApproval = %q, want %q", UpdateModeApproval, "approval")
	}
	for name, test := range map[string]struct {
		cfg              *Config
		wantMode         string
		wantInstalls     bool
		wantNeedsRequest bool
	}{
		"empty is approval":      {&Config{}, UpdateModeApproval, true, true},
		"explicit approval":      {&Config{Updates: UpdateConfig{Mode: UpdateModeApproval}}, UpdateModeApproval, true, true},
		"explicit automatic":     {&Config{Updates: UpdateConfig{Mode: UpdateModeAutomatic}}, UpdateModeAutomatic, true, false},
		"explicit managed":       {&Config{Updates: UpdateConfig{Mode: UpdateModeManaged}}, UpdateModeManaged, false, false},
		"native runtime default": {&Config{RuntimeMode: "native"}, UpdateModeApproval, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := test.cfg.UpdateMode(); got != test.wantMode {
				t.Fatalf("UpdateMode() = %q, want %q", got, test.wantMode)
			}
			if got := test.cfg.AllowsManagedUpdates(); got != test.wantInstalls {
				t.Fatalf("AllowsManagedUpdates() = %v, want %v", got, test.wantInstalls)
			}
			if got := test.cfg.RequiresApproval(); got != test.wantNeedsRequest {
				t.Fatalf("RequiresApproval() = %v, want %v", got, test.wantNeedsRequest)
			}
		})
	}
	var nilConfig *Config
	if nilConfig.AllowsManagedUpdates() || nilConfig.RequiresApproval() {
		t.Fatal("a nil config must neither install nor wait for approval")
	}
}

func TestUpdateModeContainerRuntimeIsAlwaysTheStrictestMode(t *testing.T) {
	for _, mode := range []string{"", UpdateModeAutomatic, UpdateModeApproval, UpdateModeManaged} {
		cfg := &Config{RuntimeMode: "container", Updates: UpdateConfig{Mode: mode}}
		if got := cfg.UpdateMode(); got != UpdateModeManaged {
			t.Fatalf("container with updates.mode %q = %q, want managed", mode, got)
		}
		if cfg.AllowsManagedUpdates() || cfg.RequiresApproval() {
			t.Fatalf("container with updates.mode %q must neither install nor wait for approval", mode)
		}
	}
}

func TestLoadUpdateModeDefaultsToApprovalAndKeepsAnExplicitChoice(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "agent.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for name, test := range map[string]struct {
		body string
		env  string
		want string
	}{
		"no updates block":       {`{"server_url":"https://api.printerms.com"}`, "", UpdateModeApproval},
		"empty mode":             {`{"server_url":"https://api.printerms.com","updates":{"mode":""}}`, "", UpdateModeApproval},
		"approval in the file":   {`{"server_url":"https://api.printerms.com","updates":{"mode":"approval"}}`, "", UpdateModeApproval},
		"automatic in the file":  {`{"server_url":"https://api.printerms.com","updates":{"mode":"automatic"}}`, "", UpdateModeAutomatic},
		"managed in the file":    {`{"server_url":"https://api.printerms.com","updates":{"mode":"managed"}}`, "", UpdateModeManaged},
		"approval from the env":  {`{"server_url":"https://api.printerms.com","updates":{"mode":"automatic"}}`, "approval", UpdateModeApproval},
		"automatic from the env": {`{"server_url":"https://api.printerms.com"}`, "automatic", UpdateModeAutomatic},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("DCA_UPDATE_MODE", test.env)
			cfg, err := Load(write(t, test.body))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := cfg.UpdateMode(); got != test.want {
				t.Fatalf("UpdateMode() = %q (updates %+v), want %q", got, cfg.Updates, test.want)
			}
		})
	}
}

func TestLoadEnvOnlyUpdateModeDefaultsToApproval(t *testing.T) {
	t.Setenv("DCA_SERVER_URL", "https://api.printerms.com")
	t.Setenv("DCA_DATA_DIR", t.TempDir())
	t.Setenv("DCA_UPDATE_MODE", "")
	cfg, err := Load(filepath.Join(t.TempDir(), "nope", "agent.json"))
	if err != nil {
		t.Fatalf("env-only Load: %v", err)
	}
	if got := cfg.UpdateMode(); got != UpdateModeApproval {
		t.Fatalf("UpdateMode() = %q, want approval", got)
	}
}

func TestUpdateModeStillRejectsUnknownValuesNextToApproval(t *testing.T) {
	for _, mode := range []string{"force", "manual", "auto", "approve"} {
		path := filepath.Join(t.TempDir(), "agent.json")
		body := `{"server_url":"https://api.printerms.com","updates":{"mode":"` + mode + `"}}`
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "updates.mode") {
			t.Fatalf("Load(updates.mode %q) error = %v, want update mode validation failure", mode, err)
		}
	}
}

func TestDeviceWalkPolicyDefaultsOnAndIsLocalOnly(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "agent.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg, err := Load(write(t, `{"server_url":"https://api.printerms.com"}`))
	if err != nil || !cfg.AllowsDeviceWalks() || cfg.Support.DeviceWalks != DeviceWalksEnabled {
		t.Fatalf("default device-walk policy = %+v, %v", cfg, err)
	}
	cfg, err = Load(write(t, `{"server_url":"https://api.printerms.com","support":{"device_walks":"Disabled"}}`))
	if err != nil || cfg.AllowsDeviceWalks() {
		t.Fatalf("file policy disabled = %+v, %v", cfg.Support, err)
	}
	t.Setenv("DCA_DEVICE_WALKS", "disabled")
	cfg, err = Load(write(t, `{"server_url":"https://api.printerms.com","support":{"device_walks":"enabled"}}`))
	if err != nil || cfg.AllowsDeviceWalks() {
		t.Fatalf("environment policy must win: %+v, %v", cfg.Support, err)
	}
	t.Setenv("DCA_DEVICE_WALKS", "")
	if _, err := Load(write(t, `{"server_url":"https://api.printerms.com","support":{"device_walks":"sometimes"}}`)); err == nil ||
		!strings.Contains(err.Error(), "support.device_walks") {
		t.Fatalf("invalid policy error = %v", err)
	}
	if (*Config)(nil).AllowsDeviceWalks() {
		t.Fatal("nil config must not allow device walks")
	}
}

func TestIPPEnabledDefaultsOnAndSupportsExplicitDisable(t *testing.T) {
	if !(&Config{}).IPPEnabled() {
		t.Fatal("IPP fallback should be enabled by default")
	}
	cfg := &Config{IPP: IPPConfig{Disabled: true}}
	if cfg.IPPEnabled() {
		t.Fatal("IPP fallback ignored explicit disable")
	}
}

func TestMDNSPolicyFollowsIPPAndExplicitDisable(t *testing.T) {
	tests := []struct {
		name string
		ipp  IPPConfig
		want bool
	}{
		{name: "default enabled", want: true},
		{name: "explicit mDNS disable", ipp: IPPConfig{MDNSDisabled: true}},
		{name: "all IPP disabled", ipp: IPPConfig{Disabled: true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{IPP: test.ipp}
			if got := cfg.MDNSEnabled(); got != test.want {
				t.Fatalf("MDNSEnabled() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestWSDiscoveryRequiresExplicitOptIn(t *testing.T) {
	if (&Config{}).WSDEnabled() {
		t.Fatal("WS-Discovery must be disabled by default")
	}
	cfg := &Config{Discovery: DiscoveryConfig{WSDiscoveryEnabled: true}}
	if !cfg.WSDEnabled() {
		t.Fatal("explicit WS-Discovery opt-in was ignored")
	}
}

func TestIPPUSBConnectorRequiresExplicitOptInAndIPPPolicy(t *testing.T) {
	if (&Config{}).IPPUSBEnabled() {
		t.Fatal("IPP-over-USB must be disabled by default")
	}
	cfg := &Config{LocalConnector: LocalConnectorConfig{IPPUSBEnabled: true}}
	if !cfg.IPPUSBEnabled() {
		t.Fatal("explicit IPP-over-USB opt-in was ignored")
	}
	cfg.IPP.Disabled = true
	if cfg.IPPUSBEnabled() {
		t.Fatal("global IPP disable must suppress IPP-over-USB")
	}
}

func TestLoadNormalizesIPPSHostAndCertificateFingerprint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ipps.json")
	colonFingerprint := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	body := `{"server_url":"https://api.printerms.com","ipp":{"ipps_hosts":{"::ffff:192.0.2.10":{"certificate_sha256":"` + colonFingerprint + `"}}}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	pins := cfg.IPPSCertificatePins()
	if pins["192.0.2.10"] != strings.Repeat("ab", 32) {
		t.Fatalf("normalized IPPS pins = %v", pins)
	}
	pins["192.0.2.10"] = "changed"
	if cfg.IPP.IPPSHosts["192.0.2.10"].CertificateSHA256 == "changed" {
		t.Fatal("IPPSCertificatePins() exposed mutable configuration state")
	}
}

func TestLoadRejectsUnsafeIPPSConfiguration(t *testing.T) {
	tests := []struct {
		name string
		ipp  string
	}{
		{name: "hostname instead of literal address", ipp: `{"ipps_hosts":{"printer.local":{}}}`},
		{name: "short certificate fingerprint", ipp: `{"ipps_hosts":{"192.0.2.10":{"certificate_sha256":"abcd"}}}`},
		{name: "disabled with secure hosts", ipp: `{"disabled":true,"ipps_hosts":{"192.0.2.10":{}}}`},
		{name: "duplicate canonical address", ipp: `{"ipps_hosts":{"192.0.2.10":{},"::ffff:192.0.2.10":{}}}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "invalid-ipps.json")
			body := `{"server_url":"https://api.printerms.com","ipp":` + test.ipp + `}`
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load() accepted unsafe IPPS configuration")
			}
		})
	}
}

func TestSavedTokenLoadsBackFromAPrivateFile(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if cfg.LoadToken() != "" {
		t.Fatal("fresh data dir should have no token")
	}
	if err := cfg.SaveToken("dca_live_secret"); err != nil {
		t.Fatalf("SaveToken: %v", err)
	}
	if got := cfg.LoadToken(); got != "dca_live_secret" {
		t.Fatalf("LoadToken = %q", got)
	}
	assertPrivateFilePermissions(t, cfg.TokenPath())
}

func TestRemoteConfigScanRangesPolicy(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "agent.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg, err := Load(write(t, `{"server_url":"https://api.printerms.com"}`))
	if err != nil || cfg.RemoteConfig.ScanRanges != "open" {
		t.Fatalf("default policy = %q, %v; want open", cfg.RemoteConfig.ScanRanges, err)
	}
	for _, policy := range []string{"open", "bounded", "locked"} {
		cfg, err := Load(write(t, `{"server_url":"https://api.printerms.com","remote_config":{"scan_ranges":"`+policy+`"}}`))
		if err != nil || cfg.RemoteConfig.ScanRanges != policy {
			t.Fatalf("policy %q = %q, %v", policy, cfg.RemoteConfig.ScanRanges, err)
		}
	}
	for _, policy := range []string{"sometimes", "closed", "all", "1"} {
		_, err := Load(write(t, `{"server_url":"https://api.printerms.com","remote_config":{"scan_ranges":"`+policy+`"}}`))
		if err == nil || !strings.Contains(err.Error(), "remote_config.scan_ranges") {
			t.Fatalf("policy %q error = %v, want remote_config.scan_ranges validation failure", policy, err)
		}
	}
}

func TestRemoteConfigScanRangesEnvOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"server_url":"https://api.printerms.com","remote_config":{"scan_ranges":"open"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DCA_REMOTE_SCAN_RANGES", "locked")
	cfg, err := Load(path)
	if err != nil || cfg.RemoteConfig.ScanRanges != "locked" {
		t.Fatalf("environment policy must win: %q, %v", cfg.RemoteConfig.ScanRanges, err)
	}
	t.Setenv("DCA_REMOTE_SCAN_RANGES", "")
	cfg, err = Load(path)
	if err != nil || cfg.RemoteConfig.ScanRanges != "open" {
		t.Fatalf("empty environment must not override the file: %q, %v", cfg.RemoteConfig.ScanRanges, err)
	}
	t.Setenv("DCA_REMOTE_SCAN_RANGES", "bounded")
	t.Setenv("DCA_SERVER_URL", "https://api.printerms.com")
	t.Setenv("DCA_DATA_DIR", t.TempDir())
	cfg, err = Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil || cfg.RemoteConfig.ScanRanges != "bounded" {
		t.Fatalf("env-only policy = %q, %v", cfg.RemoteConfig.ScanRanges, err)
	}
	t.Setenv("DCA_REMOTE_SCAN_RANGES", "everything")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "remote_config.scan_ranges") {
		t.Fatalf("invalid environment policy error = %v", err)
	}
}

func TestRemoteConfigPolicyDefaultsAndSerialization(t *testing.T) {
	t.Setenv("DCA_REMOTE_SCAN_RANGES", "")
	if got := Bare().RemoteConfig.ScanRanges; got != ScanRangePolicyOpen {
		t.Fatalf("Bare() policy = %q, want open", got)
	}
	t.Setenv("DCA_REMOTE_SCAN_RANGES", " Bounded ")
	if got := Bare().RemoteConfig.ScanRanges; got != ScanRangePolicyBounded {
		t.Fatalf("environment policy is not normalized: %q", got)
	}
	encoded, err := json.Marshal(Config{ServerURL: "https://api.printerms.com"})
	if err != nil || strings.Contains(string(encoded), "remote_config") {
		t.Fatalf("unset policy serialized as %s (%v)", encoded, err)
	}
	encoded, err = json.Marshal(Config{RemoteConfig: RemoteConfigPolicy{ScanRanges: ScanRangePolicyLocked}})
	if err != nil || !strings.Contains(string(encoded), `"remote_config":{"scan_ranges":"locked"}`) {
		t.Fatalf("set policy serialized as %s (%v)", encoded, err)
	}
}

func loadSNMPJSON(t *testing.T, snmpBody string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snmp.json")
	body := `{"server_url":"https://api.printerms.com","snmp":` + snmpBody + `}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

const strongV3 = `{"username":"monitor","auth_protocol":"SHA256","auth_passphrase":"authsecret","priv_protocol":"AES","priv_passphrase":"privsecret"}`

func TestSNMPMinVersionAcceptsEachValue(t *testing.T) {
	tests := []struct {
		name, body, wantVersion string
		wantCommunities         []string
	}{
		{name: "v1", body: `{"min_version":"v1"}`, wantVersion: "v1", wantCommunities: []string{"public"}},
		{name: "v2c", body: `{"min_version":"v2c"}`, wantVersion: "v2c", wantCommunities: []string{"public"}},
		{name: "normalised", body: `{"min_version":" V2C "}`, wantVersion: "v2c", wantCommunities: []string{"public"}},
		{name: "v3", body: `{"min_version":"v3","v3":` + strongV3 + `}`, wantVersion: "v3", wantCommunities: nil},
		{name: "empty means v1", body: `{}`, wantVersion: "v1", wantCommunities: []string{"public"}},
		{name: "explicit communities kept for v2c", body: `{"min_version":"v2c","communities":["lan-ro"]}`, wantVersion: "v2c", wantCommunities: []string{"lan-ro"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadSNMPJSON(t, tt.body)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.SNMP.MinVersion != tt.wantVersion {
				t.Errorf("min_version = %q, want %q", cfg.SNMP.MinVersion, tt.wantVersion)
			}
			if !reflect.DeepEqual(cfg.SNMP.Communities, tt.wantCommunities) && (len(cfg.SNMP.Communities) != 0 || len(tt.wantCommunities) != 0) {
				t.Errorf("communities = %v, want %v", cfg.SNMP.Communities, tt.wantCommunities)
			}
		})
	}
}

func TestSNMPMinVersionDefaultsToV3WhenV3CredentialsAreConfigured(t *testing.T) {
	tests := []struct {
		name, body, wantVersion string
		wantCommunities         []string
	}{
		{name: "v3 credentials, no min_version", body: `{"v3":` + strongV3 + `}`, wantVersion: "v3", wantCommunities: nil},
		{name: "v3 credentials and communities, no min_version", body: `{"v3":` + strongV3 + `,"communities":["lan-ro"]}`, wantVersion: "v3", wantCommunities: []string{"lan-ro"}},
		{name: "explicit v1 wins", body: `{"min_version":"v1","v3":` + strongV3 + `}`, wantVersion: "v1", wantCommunities: []string{"public"}},
		{name: "explicit v2c wins", body: `{"min_version":"v2c","v3":` + strongV3 + `}`, wantVersion: "v2c", wantCommunities: []string{"public"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadSNMPJSON(t, tt.body)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := cfg.SNMPMinVersion(); string(got) != tt.wantVersion || cfg.SNMP.MinVersion != tt.wantVersion {
				t.Errorf("min_version = %q (field %q), want %q", got, cfg.SNMP.MinVersion, tt.wantVersion)
			}
			if !reflect.DeepEqual(cfg.SNMP.Communities, tt.wantCommunities) && (len(cfg.SNMP.Communities) != 0 || len(tt.wantCommunities) != 0) {
				t.Errorf("communities = %v, want %v", cfg.SNMP.Communities, tt.wantCommunities)
			}
			if cfg.SNMPV3Missing() {
				t.Error("SNMPV3Missing() = true with v3 credentials configured")
			}
		})
	}
}

func TestSNMPMinVersionWithoutLoad(t *testing.T) {
	var nilConfig *Config
	if got := nilConfig.SNMPMinVersion(); got != snmp.V1 {
		t.Errorf("nil config = %q, want v1", got)
	}
	cfg := &Config{}
	if got := cfg.SNMPMinVersion(); got != snmp.V1 {
		t.Errorf("empty config = %q, want v1", got)
	}
	cfg.SNMP.V3 = &snmp.V3Credentials{Username: "  "}
	if got := cfg.SNMPMinVersion(); got != snmp.V1 {
		t.Errorf("blank v3 username = %q, want v1", got)
	}
	cfg.SNMP.V3.Username = "monitor"
	if got := cfg.SNMPMinVersion(); got != snmp.V3 {
		t.Errorf("v3 username = %q, want v3", got)
	}
	cfg.SNMP.MinVersion = "V2C"
	if got := cfg.SNMPMinVersion(); got != snmp.V2c {
		t.Errorf("explicit v2c = %q, want v2c", got)
	}
}

func TestSNMPMinVersionRejectsUnknownValue(t *testing.T) {
	for _, value := range []string{"v4", "v2", "3", "none", "v1,v2c"} {
		if _, err := loadSNMPJSON(t, `{"min_version":"`+value+`"}`); err == nil {
			t.Errorf("min_version %q was accepted", value)
		} else if !strings.Contains(err.Error(), "min_version") {
			t.Errorf("min_version %q error %q does not name the setting", value, err)
		}
	}
}

func TestSNMPV3MinimumInjectsNoPublicCommunity(t *testing.T) {
	cfg, err := loadSNMPJSON(t, `{"min_version":"v3","v3":`+strongV3+`}`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, community := range cfg.SNMP.Communities {
		if community == "public" {
			t.Fatalf("communities = %v, want no automatic public fallback with min_version v3", cfg.SNMP.Communities)
		}
	}
	if cfg.SNMPV3Missing() {
		t.Error("SNMPV3Missing() = true although v3 credentials are configured")
	}
}

func TestSNMPV3MinimumWithoutCredentialsLoadsAndReportsMissing(t *testing.T) {
	cfg, err := loadSNMPJSON(t, `{"min_version":"v3"}`)
	if err != nil {
		t.Fatalf("Load must not fail so the service can still heartbeat: %v", err)
	}
	if !cfg.SNMPV3Missing() {
		t.Error("SNMPV3Missing() = false for min_version v3 without snmp.v3")
	}
	if len(cfg.SNMP.Communities) != 0 {
		t.Errorf("communities = %v, want none", cfg.SNMP.Communities)
	}
	cfg, err = loadSNMPJSON(t, `{"min_version":"v3","v3":{"username":"  "}}`)
	if err == nil && !cfg.SNMPV3Missing() {
		t.Error("SNMPV3Missing() = false for a v3 block without a username")
	}
}

func TestSNMPWeakV3CryptoRequiresExplicitOptIn(t *testing.T) {
	md5Auth := `{"username":"m","auth_protocol":"MD5","auth_passphrase":"authsecret"}`
	desPriv := `{"username":"m","auth_protocol":"SHA256","auth_passphrase":"authsecret","priv_protocol":"DES","priv_passphrase":"privsecret"}`
	lower := `{"username":"m","auth_protocol":"md5","auth_passphrase":"authsecret"}`
	const want = "snmp.v3: MD5/DES requires allow_weak_v3_crypto"
	for name, creds := range map[string]string{"md5": md5Auth, "des": desPriv, "lower-case md5": lower} {
		t.Run(name+" rejected by default", func(t *testing.T) {
			_, err := loadSNMPJSON(t, `{"v3":`+creds+`}`)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Load error = %v, want it to contain %q", err, want)
			}
		})
		t.Run(name+" rejected with the flag explicitly false", func(t *testing.T) {
			_, err := loadSNMPJSON(t, `{"allow_weak_v3_crypto":false,"v3":`+creds+`}`)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Load error = %v, want it to contain %q", err, want)
			}
		})
		t.Run(name+" rejected whatever the minimum version", func(t *testing.T) {
			_, err := loadSNMPJSON(t, `{"min_version":"v3","v3":`+creds+`}`)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Load error = %v, want it to contain %q", err, want)
			}
		})
		t.Run(name+" accepted with the flag", func(t *testing.T) {
			cfg, err := loadSNMPJSON(t, `{"allow_weak_v3_crypto":true,"v3":`+creds+`}`)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !cfg.SNMP.AllowWeakV3Crypto {
				t.Error("allow_weak_v3_crypto was not loaded")
			}
		})
	}
	t.Run("strong crypto needs no flag", func(t *testing.T) {
		cfg, err := loadSNMPJSON(t, `{"v3":`+strongV3+`}`)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.SNMP.AllowWeakV3Crypto {
			t.Error("allow_weak_v3_crypto defaulted to true")
		}
	})
	t.Run("flag does not excuse other invalid credentials", func(t *testing.T) {
		_, err := loadSNMPJSON(t, `{"allow_weak_v3_crypto":true,"v3":{"username":"m","auth_protocol":"MD5","auth_passphrase":"short"}}`)
		if err == nil {
			t.Fatal("a too-short passphrase was accepted")
		}
	})
}

func TestSNMPSettingsRoundTripThroughJSON(t *testing.T) {
	encoded, err := json.Marshal(SNMPConfig{MinVersion: "v2c", AllowWeakV3Crypto: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"min_version":"v2c"`, `"allow_weak_v3_crypto":true`} {
		if !strings.Contains(string(encoded), key) {
			t.Errorf("%s missing from %s", key, encoded)
		}
	}
}

func TestServerURLHostRuleRefusesMalformedPrinterMSNames(t *testing.T) {
	for _, rawURL := range []string{
		"https://.printerms.com",
		"https://api..printerms.com",
		"https://api.printerms.com.",
	} {
		t.Run(rawURL, func(t *testing.T) {
			clearServerURLEnv(t)
			_, err := loadServerURLConfig(t, fmt.Sprintf(`{"server_url":%q}`, rawURL))
			if err == nil || !strings.Contains(err.Error(), "allow_custom_server_url") {
				t.Fatalf("Load(%q) error = %v, want the host rule naming the override", rawURL, err)
			}
		})
	}
}

func TestServerURLEnvironmentOverrideSetsTheField(t *testing.T) {
	clearServerURLEnv(t)
	t.Setenv("DCA_ALLOW_CUSTOM_SERVER_URL", " 1 ")
	cfg, err := loadServerURLConfig(t, `{"server_url":"https://dca.customer.example"}`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.AllowCustomServerURL {
		t.Fatal("DCA_ALLOW_CUSTOM_SERVER_URL=1 did not set AllowCustomServerURL")
	}

	t.Setenv("DCA_ALLOW_CUSTOM_SERVER_URL", "0")
	cfg, err = loadServerURLConfig(t, `{"server_url":"https://dca.customer.example","allow_custom_server_url":true}`)
	if err != nil || !cfg.AllowCustomServerURL {
		t.Fatalf("Load with config override and env 0: cfg=%+v err=%v", cfg, err)
	}
}

func TestServerURLAndTLSFieldsStayOutOfDefaultJSON(t *testing.T) {
	encoded, err := json.Marshal(Config{ServerURL: "https://api.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"allow_custom_server_url", "proxy_url", "strict_tls", "server_spki_sha256"} {
		if strings.Contains(string(encoded), key) {
			t.Errorf("%s written for a default config: %s", key, encoded)
		}
	}
	encoded, err = json.Marshal(Config{AllowCustomServerURL: true, ProxyURL: "http://proxy:3128", StrictTLS: true, ServerSPKISHA256: []string{"pin"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"allow_custom_server_url":true`, `"proxy_url":"http://proxy:3128"`, `"strict_tls":true`, `"server_spki_sha256":["pin"]`} {
		if !strings.Contains(string(encoded), key) {
			t.Errorf("%s missing from %s", key, encoded)
		}
	}
}

func TestProxyURLValidation(t *testing.T) {
	tests := []struct {
		name    string
		proxy   string
		wantErr bool
	}{
		{name: "http proxy", proxy: "http://proxy.corp.example:3128"},
		{name: "https proxy", proxy: "https://proxy.corp.example"},
		{name: "socks5 proxy", proxy: "socks5://10.0.0.5:1080"},
		{name: "proxy credentials", proxy: "http://user:secret@proxy.corp.example:3128"},
		{name: "trailing slash", proxy: "http://proxy.corp.example:3128/"},
		{name: "surrounding spaces", proxy: "  http://proxy.corp.example:3128  "},
		{name: "no scheme", proxy: "proxy.corp.example:3128", wantErr: true},
		{name: "unsupported scheme", proxy: "ftp://proxy.corp.example", wantErr: true},
		{name: "no host", proxy: "http://", wantErr: true},
		{name: "path", proxy: "http://proxy.corp.example/pac", wantErr: true},
		{name: "query", proxy: "http://proxy.corp.example?x=1", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clearServerURLEnv(t)
			cfg, err := loadServerURLConfig(t, fmt.Sprintf(`{"server_url":"https://api.printerms.com","proxy_url":%q}`, test.proxy))
			if (err != nil) != test.wantErr {
				t.Fatalf("Load(proxy_url=%q) error = %v, wantErr %v", test.proxy, err, test.wantErr)
			}
			if err != nil {
				if !strings.Contains(err.Error(), "proxy_url") {
					t.Fatalf("error %q should name proxy_url", err)
				}
				return
			}
			if cfg.ProxyURL != strings.TrimSpace(test.proxy) {
				t.Fatalf("ProxyURL = %q", cfg.ProxyURL)
			}
		})
	}
	t.Run("environment value is validated too", func(t *testing.T) {
		clearServerURLEnv(t)
		t.Setenv("DCA_PROXY_URL", "proxy-without-scheme:3128")
		if _, err := loadServerURLConfig(t, `{"server_url":"https://api.printerms.com"}`); err == nil {
			t.Fatal("a malformed DCA_PROXY_URL was accepted")
		}
	})
}

func TestServerSPKIPinFormat(t *testing.T) {
	short := base64.StdEncoding.EncodeToString([]byte("too short"))
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "pins without strict_tls are kept", body: `"server_spki_sha256":` + pinListJSON(2)},
		{name: "pin with spaces", body: `"strict_tls":true,"server_spki_sha256":[" ` + testSPKIPin(0) + ` "]`},
		{name: "not base64", body: `"strict_tls":true,"server_spki_sha256":["not base64!"]`, wantErr: true},
		{name: "wrong digest length", body: `"strict_tls":true,"server_spki_sha256":["` + short + `"]`, wantErr: true},
		{name: "empty pin", body: `"strict_tls":true,"server_spki_sha256":[""]`, wantErr: true},
		{name: "five pins without strict_tls", body: `"server_spki_sha256":` + pinListJSON(5), wantErr: true},
		{name: "bad pin without strict_tls", body: `"server_spki_sha256":["x"]`, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clearServerURLEnv(t)
			cfg, err := loadServerURLConfig(t, `{"server_url":"https://api.printerms.com",`+test.body+`}`)
			if (err != nil) != test.wantErr {
				t.Fatalf("Load() error = %v, wantErr %v", err, test.wantErr)
			}
			if err != nil {
				if !strings.Contains(err.Error(), "server_spki_sha256") {
					t.Fatalf("error %q should name server_spki_sha256", err)
				}
				return
			}
			for _, pin := range cfg.ServerSPKISHA256 {
				if pin != strings.TrimSpace(pin) {
					t.Fatalf("pin %q was not trimmed", pin)
				}
			}
		})
	}
}

func TestBareReadsTheServerURLOverrideAndProxyFromTheEnvironment(t *testing.T) {
	clearServerURLEnv(t)
	t.Setenv("DCA_ALLOW_CUSTOM_SERVER_URL", "1")
	t.Setenv("DCA_PROXY_URL", " http://proxy.corp.example:3128 ")
	cfg := Bare()
	if !cfg.AllowCustomServerURL || cfg.ProxyURL != "http://proxy.corp.example:3128" {
		t.Fatalf("Bare() = allow %v proxy %q", cfg.AllowCustomServerURL, cfg.ProxyURL)
	}
}

func TestLoadValidatesStatusFileAndWindowsTray(t *testing.T) {
	dir := t.TempDir()
	statusFile, err := json.Marshal(filepath.Join(dir, "AgentStatus", "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		`{"server_url":"https://api.printerms.com","status_file":` + string(statusFile) + `,"windows_tray":"disabled"}`: true,
		`{"server_url":"https://api.printerms.com","status_file":"relative/status.json"}`:                               false,
		`{"server_url":"https://api.printerms.com","windows_tray":"off"}`:                                               false,
	}
	for body, valid := range cases {
		path := filepath.Join(dir, "agent.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); (err == nil) != valid {
			t.Errorf("Load(%s) error = %v, want valid=%v", body, err, valid)
		}
	}
}

func TestTokenStateDistinguishesMissingFromUnreadable(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if token, err := cfg.TokenState(); token != "" || err != nil {
		t.Fatalf("missing token: got %q, %v", token, err)
	}
	if err := os.MkdirAll(cfg.TokenPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.TokenState(); err == nil {
		t.Fatal("unreadable token reported as not enrolled")
	}
	if cfg.LoadToken() != "" {
		t.Fatal("LoadToken returned a value for an unreadable token")
	}
}
