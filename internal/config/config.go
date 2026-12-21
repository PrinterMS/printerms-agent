package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/meterstate"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type Config struct {
	ServerURL            string               `json:"server_url"`
	AllowCustomServerURL bool                 `json:"allow_custom_server_url,omitempty"`
	ProxyURL             string               `json:"proxy_url,omitempty"`
	StrictTLS            bool                 `json:"strict_tls,omitempty"`
	ServerSPKISHA256     []string             `json:"server_spki_sha256,omitempty"`
	ReleaseChannel       string               `json:"release_channel,omitempty"`
	EnrollmentCode       string               `json:"enrollment_code,omitempty"`
	InstallationTicket   string               `json:"installation_ticket,omitempty"`
	InstallToken         string               `json:"-"`
	DataDir              string               `json:"data_dir"`
	RuntimeMode          string               `json:"runtime_mode,omitempty"`
	Updates              UpdateConfig         `json:"updates,omitempty"`
	Support              SupportConfig        `json:"support,omitempty"`
	RemoteConfig         RemoteConfigPolicy   `json:"remote_config,omitzero"`
	Path                 string               `json:"-"`
	LogFile              string               `json:"log_file,omitempty"`
	StatusFile           string               `json:"status_file,omitempty"`
	WindowsTray          string               `json:"windows_tray,omitempty"`
	CIDRs                []string             `json:"cidrs"`
	SNMP                 SNMPConfig           `json:"snmp"`
	IPP                  IPPConfig            `json:"ipp"`
	LocalConnector       LocalConnectorConfig `json:"local_connector,omitempty"`
	Intervals            Intervals            `json:"intervals"`
	Discovery            DiscoveryConfig      `json:"discovery"`
	Collection           CollectionConfig     `json:"collection,omitzero"`
	Ledger               LedgerConfig         `json:"ledger,omitzero"`
}

// ADR-0645
type CollectionConfig struct {
	Channels                 []string `json:"channels,omitempty"`
	EnterpriseSubtree        *bool    `json:"enterprise_subtree,omitempty"`
	Labels                   *bool    `json:"labels,omitempty"`
	Survey                   *bool    `json:"survey,omitempty"`
	MaxSNMPRequestsPerSecond int      `json:"max_snmp_requests_per_second,omitempty"`
	ReportPrinterAddress     *bool    `json:"report_printer_address,omitempty"`
}

// ADR-0647
type LedgerConfig struct {
	Enabled  *bool `json:"enabled,omitempty"`
	MaxMB    int   `json:"max_mb,omitempty"`
	MaxDays  int   `json:"max_days,omitempty"`
	Required bool  `json:"required,omitempty"`
}

const (
	UpdateModeAutomatic = "automatic"
	UpdateModeApproval  = "approval"
	UpdateModeManaged   = "managed"
)

type UpdateConfig struct {
	Mode string `json:"mode,omitempty"`
}

// ADR-0082
func (c *Config) UpdateMode() string {
	if c == nil || c.RuntimeMode == "container" {
		return UpdateModeManaged
	}
	if c.Updates.Mode == "" {
		return UpdateModeApproval
	}
	return c.Updates.Mode
}

const WindowsTrayDisabled = "disabled"

const DefaultCommunity = "public"

const (
	RoleActive  = "active"
	RoleStandby = "standby"
)

const (
	DeviceWalksEnabled  = "enabled"
	DeviceWalksDisabled = "disabled"
)

// ADR-0082
type SupportConfig struct {
	DeviceWalks string `json:"device_walks,omitempty"`
}

const (
	ScanRangePolicyOpen    = "open"
	ScanRangePolicyBounded = "bounded"
	ScanRangePolicyLocked  = "locked"
)

// ADR-0082
type RemoteConfigPolicy struct {
	ScanRanges string `json:"scan_ranges,omitempty"`
}

func (c *Config) AllowsDeviceWalks() bool {
	return c != nil && c.Support.DeviceWalks != DeviceWalksDisabled
}

func (c *Config) AllowsManagedUpdates() bool {
	mode := c.UpdateMode()
	return mode == UpdateModeAutomatic || mode == UpdateModeApproval
}

func (c *Config) RequiresApproval() bool {
	return c.UpdateMode() == UpdateModeApproval
}

type LocalConnectorConfig struct {
	IPPUSBEnabled bool `json:"ipp_usb_enabled,omitempty"`
}

func (c *Config) IPPUSBEnabled() bool {
	return c != nil && !c.IPP.Disabled && c.LocalConnector.IPPUSBEnabled
}

type IPPConfig struct {
	Disabled     bool                           `json:"disabled"`
	MDNSDisabled bool                           `json:"mdns_disabled,omitempty"`
	IPPSHosts    map[string]IPPSHostTrustPolicy `json:"ipps_hosts,omitempty"`
}

type IPPSHostTrustPolicy struct {
	CertificateSHA256 string `json:"certificate_sha256,omitempty"`
}

func (c *Config) IPPEnabled() bool {
	return c == nil || !c.IPP.Disabled
}

func (c *Config) MDNSEnabled() bool {
	return c == nil || (!c.IPP.Disabled && !c.IPP.MDNSDisabled)
}

func (c *Config) WSDEnabled() bool {
	return c != nil && c.Discovery.WSDiscoveryEnabled
}

func (c *Config) IPPSCertificatePins() map[string]string {
	if c == nil || len(c.IPP.IPPSHosts) == 0 {
		return nil
	}
	pins := make(map[string]string, len(c.IPP.IPPSHosts))
	for host, policy := range c.IPP.IPPSHosts {
		pins[host] = policy.CertificateSHA256
	}
	return pins
}

type SNMPConfig struct {
	Communities       []string            `json:"communities"`
	V3                *snmp.V3Credentials `json:"v3,omitempty"`
	MinVersion        string              `json:"min_version,omitempty"`
	AllowWeakV3Crypto bool                `json:"allow_weak_v3_crypto,omitempty"`
	TimeoutSeconds    int                 `json:"timeout_seconds"`
	Retries           int                 `json:"retries"`
}

// ADR-0082
func (c *Config) SNMPMinVersion() snmp.Version {
	if c == nil {
		return snmp.V1
	}
	version := snmp.Version(strings.ToLower(strings.TrimSpace(c.SNMP.MinVersion)))
	if version != "" {
		return version
	}
	if c.SNMP.V3 != nil && strings.TrimSpace(c.SNMP.V3.Username) != "" {
		return snmp.V3
	}
	return snmp.V1
}

func (c *Config) SNMPV3Missing() bool {
	return c != nil && c.SNMPMinVersion() == snmp.V3 &&
		(c.SNMP.V3 == nil || strings.TrimSpace(c.SNMP.V3.Username) == "")
}

type Intervals struct {
	CountersMinutes  int    `json:"counters_minutes"`
	SuppliesMinutes  int    `json:"supplies_minutes"`
	StatusMinutes    int    `json:"status_minutes"`
	HeartbeatMinutes int    `json:"heartbeat_minutes"`
	DiscoveryMinutes int    `json:"discovery_minutes"`
	ReportTime       string `json:"report_time,omitempty"`
	Timezone         string `json:"timezone,omitempty"`
}

type DiscoveryConfig struct {
	Concurrency        int  `json:"concurrency"`
	WSDiscoveryEnabled bool `json:"ws_discovery_enabled,omitempty"`
	Scanless           bool `json:"scanless"`
	ProbeDelayMs       int  `json:"probe_delay_ms"`
	MaxHosts           int  `json:"max_hosts"`
}

// ADR-0082
func Load(path string) (*Config, error) {
	var cfg Config
	raw, err := os.ReadFile(path) //nolint:gosec // operator-provided config path
	switch {
	case err == nil:
		raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
		cfg.Path = path
	case os.IsNotExist(err) && strings.TrimSpace(os.Getenv("DCA_SERVER_URL")) != "":
	default:
		return nil, fmt.Errorf("read config %s (set DCA_SERVER_URL to run without a config file): %w", path, err)
	}
	cfg.applyEnv()
	if err := cfg.applyScanRangeEnv(); err != nil {
		return nil, err
	}
	if err := cfg.applyCollectionEnv(); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ADR-0082
func (c *Config) applyScanRangeEnv() error {
	raw := strings.TrimSpace(os.Getenv("DCA_CIDRS"))
	if raw == "" {
		return nil
	}
	ranges, err := ParseScanRanges(raw)
	if err != nil {
		return fmt.Errorf("DCA_CIDRS: %w", err)
	}
	if len(ranges) > 0 {
		c.CIDRs = ranges
	}
	return nil
}

// ADR-0645
func (c *Config) applyCollectionEnv() error {
	var errs []error
	if v := strings.TrimSpace(os.Getenv("DCA_COLLECTION_CHANNELS")); v != "" {
		c.Collection.Channels = parseChannels(v)
	}
	if v, err := envSwitch(os.Getenv("DCA_COLLECTION_ENTERPRISE_SUBTREE")); v != nil || err != nil {
		c.Collection.EnterpriseSubtree, errs = v, append(errs, err)
	}
	if v, err := envSwitch(os.Getenv("DCA_COLLECTION_LABELS")); v != nil || err != nil {
		c.Collection.Labels, errs = v, append(errs, err)
	}
	if v, err := envSwitch(os.Getenv("DCA_COLLECTION_SURVEY")); v != nil || err != nil {
		c.Collection.Survey, errs = v, append(errs, err)
	}
	if v, err := envInt(os.Getenv("DCA_COLLECTION_MAX_SNMP_REQUESTS_PER_SECOND")); v != 0 || err != nil {
		c.Collection.MaxSNMPRequestsPerSecond, errs = v, append(errs, err)
	}
	if v, err := envSwitch(os.Getenv("DCA_COLLECTION_REPORT_PRINTER_ADDRESS")); v != nil || err != nil {
		c.Collection.ReportPrinterAddress, errs = v, append(errs, err)
	}
	if v, err := envSwitch(os.Getenv("DCA_LEDGER_ENABLED")); v != nil || err != nil {
		c.Ledger.Enabled, errs = v, append(errs, err)
	}
	if v, err := envInt(os.Getenv("DCA_LEDGER_MAX_MB")); v != 0 || err != nil {
		c.Ledger.MaxMB, errs = v, append(errs, err)
	}
	if v, err := envInt(os.Getenv("DCA_LEDGER_MAX_DAYS")); v != 0 || err != nil {
		c.Ledger.MaxDays, errs = v, append(errs, err)
	}
	if v, err := envSwitch(os.Getenv("DCA_LEDGER_REQUIRED")); v != nil || err != nil {
		c.Ledger.Required, errs = v != nil && *v, append(errs, err)
	}
	return errors.Join(errs...)
}

// ADR-0082
func Bare() *Config {
	var cfg Config
	cfg.applyEnv()
	cfg.applyDefaults()
	return &cfg
}

// ADR-0082
func (c *Config) applyEnv() {
	if v := strings.TrimSpace(os.Getenv("DCA_SERVER_URL")); v != "" {
		c.ServerURL = v
	}
	if strings.TrimSpace(os.Getenv("DCA_ALLOW_CUSTOM_SERVER_URL")) == "1" {
		c.AllowCustomServerURL = true
	}
	if v := strings.TrimSpace(os.Getenv("DCA_PROXY_URL")); v != "" {
		c.ProxyURL = v
	}
	if v := strings.TrimSpace(os.Getenv("DCA_ENROLLMENT_CODE")); v != "" {
		c.EnrollmentCode = v
	}
	if v := strings.TrimSpace(os.Getenv("DCA_INSTALL_TICKET")); v != "" {
		c.InstallationTicket = v
	}
	if v := strings.TrimSpace(os.Getenv("DCA_INSTALL_TOKEN")); v != "" {
		c.InstallToken = v
	}
	if v := strings.TrimSpace(os.Getenv("DCA_DATA_DIR")); v != "" {
		c.DataDir = v
	}
	if v := strings.TrimSpace(os.Getenv("DCA_TIMEZONE")); v != "" {
		c.Intervals.Timezone = v
	}
	if v := strings.TrimSpace(os.Getenv("DCA_RUNTIME_MODE")); v != "" {
		c.RuntimeMode = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("DCA_UPDATE_MODE")); v != "" {
		c.Updates.Mode = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("DCA_DEVICE_WALKS")); v != "" {
		c.Support.DeviceWalks = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("DCA_REMOTE_SCAN_RANGES")); v != "" {
		c.RemoteConfig.ScanRanges = strings.ToLower(v)
	}
}

const (
	maxConcurrency     = 256
	maxRetries         = 3
	maxTimeoutSeconds  = 30
	maxProbeDelayMs    = 5000
	maxDiscoveryHosts  = 8192
	maxIPPSHosts       = 8192
	defaultConcurrency = 16
	// ADR-0082
	defaultProbeDelayMs = 50
	minutesPerDay       = 24 * 60

	MinCounterIntervalMinutes   = 60
	MinSupplyIntervalMinutes    = 60
	MinStatusIntervalMinutes    = 1
	MinHeartbeatIntervalMinutes = 1
	MinDiscoveryIntervalMinutes = 15
	MaxCounterIntervalMinutes   = 90 * minutesPerDay
	MaxSupplyIntervalMinutes    = 90 * minutesPerDay
	MaxStatusIntervalMinutes    = 60
	MaxHeartbeatIntervalMinutes = 5
	MaxDiscoveryIntervalMinutes = minutesPerDay

	DefaultCounterIntervalMinutes   = minutesPerDay
	DefaultSupplyIntervalMinutes    = minutesPerDay
	DefaultStatusIntervalMinutes    = 15
	DefaultHeartbeatIntervalMinutes = 5
	DefaultDiscoveryIntervalMinutes = 30
)

// ADR-0082
func (c *Config) applyDefaults() {
	c.ServerURL = strings.TrimRight(strings.TrimSpace(c.ServerURL), "/")
	c.ProxyURL = strings.TrimSpace(c.ProxyURL)
	for index, pin := range c.ServerSPKISHA256 {
		c.ServerSPKISHA256[index] = strings.TrimSpace(pin)
	}
	c.EnrollmentCode = strings.TrimSpace(c.EnrollmentCode)
	c.InstallationTicket = strings.TrimSpace(c.InstallationTicket)
	if c.DataDir == "" {
		c.DataDir = "."
	}
	c.RuntimeMode = strings.ToLower(strings.TrimSpace(c.RuntimeMode))
	if c.RuntimeMode == "" {
		c.RuntimeMode = "native"
	}
	c.Support.DeviceWalks = strings.ToLower(strings.TrimSpace(c.Support.DeviceWalks))
	if c.Support.DeviceWalks == "" {
		c.Support.DeviceWalks = DeviceWalksEnabled
	}
	c.Updates.Mode = strings.ToLower(strings.TrimSpace(c.Updates.Mode))
	if c.Updates.Mode == "" {
		c.Updates.Mode = UpdateModeApproval
	}
	c.RemoteConfig.ScanRanges = strings.ToLower(strings.TrimSpace(c.RemoteConfig.ScanRanges))
	if c.RemoteConfig.ScanRanges == "" {
		c.RemoteConfig.ScanRanges = ScanRangePolicyOpen
	}
	c.SNMP.MinVersion = string(c.SNMPMinVersion())
	if len(c.SNMP.Communities) == 0 && c.SNMPMinVersion() != snmp.V3 {
		c.SNMP.Communities = []string{DefaultCommunity}
	}
	if c.SNMP.TimeoutSeconds <= 0 {
		c.SNMP.TimeoutSeconds = 2
	}
	if c.SNMP.Retries <= 0 {
		c.SNMP.Retries = 1
	}
	setDefaultMinutes(&c.Intervals.CountersMinutes, DefaultCounterIntervalMinutes)
	setDefaultMinutes(&c.Intervals.SuppliesMinutes, DefaultSupplyIntervalMinutes)
	setDefaultMinutes(&c.Intervals.StatusMinutes, DefaultStatusIntervalMinutes)
	setDefaultMinutes(&c.Intervals.HeartbeatMinutes, DefaultHeartbeatIntervalMinutes)
	setDefaultMinutes(&c.Intervals.DiscoveryMinutes, DefaultDiscoveryIntervalMinutes)
	if c.Discovery.Concurrency <= 0 {
		c.Discovery.Concurrency = defaultConcurrency
	}
	if c.Discovery.ProbeDelayMs <= 0 {
		c.Discovery.ProbeDelayMs = defaultProbeDelayMs
	}
	if c.Discovery.MaxHosts <= 0 {
		c.Discovery.MaxHosts = maxDiscoveryHosts
	}
	c.collectionDefaults()
	c.clamp()
}

// ADR-0082
func (c *Config) clamp() {
	c.Intervals.CountersMinutes = clampMinutes(c.Intervals.CountersMinutes, MinCounterIntervalMinutes, MaxCounterIntervalMinutes)
	c.Intervals.SuppliesMinutes = clampMinutes(c.Intervals.SuppliesMinutes, MinSupplyIntervalMinutes, MaxSupplyIntervalMinutes)
	c.Intervals.StatusMinutes = clampMinutes(c.Intervals.StatusMinutes, MinStatusIntervalMinutes, MaxStatusIntervalMinutes)
	c.Intervals.HeartbeatMinutes = clampMinutes(c.Intervals.HeartbeatMinutes, MinHeartbeatIntervalMinutes, MaxHeartbeatIntervalMinutes)
	c.Intervals.DiscoveryMinutes = clampMinutes(c.Intervals.DiscoveryMinutes, MinDiscoveryIntervalMinutes, MaxDiscoveryIntervalMinutes)
	c.SNMP.TimeoutSeconds = min(c.SNMP.TimeoutSeconds, maxTimeoutSeconds)
	c.SNMP.Retries = min(c.SNMP.Retries, maxRetries)
	c.Discovery.Concurrency = min(c.Discovery.Concurrency, maxConcurrency)
	c.Discovery.MaxHosts = min(c.Discovery.MaxHosts, maxDiscoveryHosts)
	c.Discovery.ProbeDelayMs = min(max(c.Discovery.ProbeDelayMs, 0), maxProbeDelayMs)
}

// ADR-0082
func clampMinutes(value, minimum, maximum int) int {
	return min(max(value, minimum), maximum)
}

func setDefaultMinutes(value *int, fallback int) {
	if *value <= 0 {
		*value = fallback
	}
}

func (c *Config) validate() error {
	if c.ServerURL == "" {
		return errors.New("server_url is required")
	}
	if err := validateServerURL(c.ServerURL, c.AllowCustomServerURL); err != nil {
		return err
	}
	if err := validateProxyURL(c.ProxyURL); err != nil {
		return err
	}
	if err := c.validateServerPins(); err != nil {
		return err
	}
	if c.RuntimeMode != "native" && c.RuntimeMode != "container" {
		return errors.New("runtime_mode must be native or container")
	}
	if c.StatusFile != "" && !filepath.IsAbs(c.StatusFile) {
		return errors.New("status_file must be an absolute path")
	}
	if c.WindowsTray != "" && c.WindowsTray != WindowsTrayDisabled {
		return errors.New("windows_tray must be empty or disabled")
	}
	switch c.Updates.Mode {
	case UpdateModeAutomatic, UpdateModeApproval, UpdateModeManaged:
	default:
		return errors.New("updates.mode must be automatic, approval or managed")
	}
	if c.Support.DeviceWalks != DeviceWalksEnabled && c.Support.DeviceWalks != DeviceWalksDisabled {
		return errors.New("support.device_walks must be enabled or disabled")
	}
	switch c.RemoteConfig.ScanRanges {
	case ScanRangePolicyOpen, ScanRangePolicyBounded, ScanRangePolicyLocked:
	default:
		return errors.New("remote_config.scan_ranges must be open, bounded or locked")
	}
	if c.Intervals.Timezone != "" {
		if _, err := time.LoadLocation(c.Intervals.Timezone); err != nil {
			return fmt.Errorf("intervals.timezone must be a valid IANA timezone: %w", err)
		}
	}
	switch c.SNMPMinVersion() {
	case snmp.V1, snmp.V2c, snmp.V3:
	default:
		return errors.New("snmp.min_version must be v1, v2c or v3")
	}
	if c.SNMP.V3 != nil {
		if err := snmp.ValidateV3Credentials(c.SNMP.V3); err != nil {
			return fmt.Errorf("snmp.v3: %w", err)
		}
		if snmp.IsWeakV3(c.SNMP.V3) && !c.SNMP.AllowWeakV3Crypto {
			return errors.New("snmp.v3: MD5/DES requires allow_weak_v3_crypto")
		}
	}
	if err := c.normalizeIPPSHosts(); err != nil {
		return err
	}
	return c.validateCollection()
}

const printerMSDomain = "printerms.com"

const maxServerSPKIPins = 4

// ADR-0082
func validateServerURL(raw string, allowCustomHost bool) error {
	parsed, err := url.Parse(raw)
	if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" {
		return errors.New("server_url must be an absolute URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("server_url must not contain credentials, a query, or a fragment")
	}

	host := strings.ToLower(parsed.Hostname())
	switch parsed.Scheme {
	case "https":
	case "http":
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return errors.New("server_url permits http only for localhost, 127.0.0.1, or ::1")
		}
	default:
		return errors.New("server_url must use https, except for loopback-only local development")
	}
	if allowCustomHost || isLoopbackHost(host) || isPrinterMSHost(host) {
		return nil
	}
	return fmt.Errorf("server_url host must be %s or *.%s (set allow_custom_server_url to override)",
		printerMSDomain, printerMSDomain)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

// ADR-0082
func isPrinterMSHost(host string) bool {
	if host == printerMSDomain {
		return true
	}
	subdomain, found := strings.CutSuffix(host, "."+printerMSDomain)
	if !found || subdomain == "" {
		return false
	}
	for label := range strings.SplitSeq(subdomain, ".") {
		if label == "" {
			return false
		}
	}
	return true
}

func validateProxyURL(raw string) error {
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" {
		return errors.New("proxy_url must be an absolute URL such as http://proxy.example:3128")
	}
	switch parsed.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return errors.New("proxy_url must use http, https, socks5 or socks5h")
	}
	if strings.Trim(parsed.Path, "/") != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("proxy_url must not contain a path, a query, or a fragment")
	}
	return nil
}

func (c *Config) validateServerPins() error {
	if c.StrictTLS && len(c.ServerSPKISHA256) == 0 {
		return fmt.Errorf("strict_tls requires 1 to %d server_spki_sha256 pins", maxServerSPKIPins)
	}
	if len(c.ServerSPKISHA256) > maxServerSPKIPins {
		return fmt.Errorf("server_spki_sha256 accepts at most %d pins, got %d", maxServerSPKIPins, len(c.ServerSPKISHA256))
	}
	for index, pin := range c.ServerSPKISHA256 {
		digest, err := base64.StdEncoding.DecodeString(pin)
		if err != nil || len(digest) != sha256.Size {
			return fmt.Errorf("server_spki_sha256[%d] must be the base64 SHA-256 of a SubjectPublicKeyInfo", index)
		}
	}
	return nil
}

func (c *Config) normalizeIPPSHosts() error {
	if len(c.IPP.IPPSHosts) == 0 {
		return nil
	}
	if c.IPP.Disabled {
		return errors.New("ipp.ipps_hosts cannot be configured while ipp.disabled is true")
	}
	if len(c.IPP.IPPSHosts) > maxIPPSHosts {
		return fmt.Errorf("ipp.ipps_hosts exceeds %d entries", maxIPPSHosts)
	}
	normalized := make(map[string]IPPSHostTrustPolicy, len(c.IPP.IPPSHosts))
	for configuredHost, policy := range c.IPP.IPPSHosts {
		address, err := netip.ParseAddr(strings.TrimSpace(configuredHost))
		if err != nil {
			return fmt.Errorf("ipp.ipps_hosts key %q must be a literal IP address", configuredHost)
		}
		host := address.Unmap().String()
		if _, duplicate := normalized[host]; duplicate {
			return fmt.Errorf("ipp.ipps_hosts contains duplicate canonical address %q", host)
		}
		fingerprint := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(policy.CertificateSHA256), ":", ""))
		if fingerprint != "" {
			decoded, decodeErr := hex.DecodeString(fingerprint)
			if decodeErr != nil || len(decoded) != 32 {
				return fmt.Errorf("ipp.ipps_hosts[%q].certificate_sha256 must be a 32-byte SHA-256 hex fingerprint", configuredHost)
			}
		}
		normalized[host] = IPPSHostTrustPolicy{CertificateSHA256: fingerprint}
	}
	c.IPP.IPPSHosts = normalized
	return nil
}

func (c *Config) SNMPTimeout() time.Duration {
	return time.Duration(c.SNMP.TimeoutSeconds) * time.Second
}

func (c *Config) IsInsecureServer() bool {
	return strings.HasPrefix(c.ServerURL, "http://")
}

// ADR-0082
func (c *Config) EnsureDataDirWritable() error {
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir %s: %w", c.DataDir, err)
	}
	probe := filepath.Join(c.DataDir, ".write_probe")
	if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
		return fmt.Errorf("data dir %s is not writable: %w", c.DataDir, err)
	}
	_ = os.Remove(probe)
	return nil
}

func (c *Config) OutboxPath() string { return filepath.Join(c.DataDir, "outbox.db") }

func (c *Config) ModelDefinitionsPath() string {
	return filepath.Join(c.DataDir, "model-definitions.json")
}

func (c *Config) ShadowModelDefinitionsPath() string {
	return filepath.Join(c.DataDir, "model-definitions-shadow.json")
}

func (c *Config) UpdateManifestPath() string {
	return filepath.Join(c.DataDir, "agent-update-manifest.json")
}

func (c *Config) UpdateCandidateDir() string {
	return filepath.Join(c.DataDir, "agent-update-candidates")
}

func (c *Config) UpdateStatusPath() string {
	return filepath.Join(c.DataDir, "agent-update-status.json")
}

func (c *Config) ImmutableRuntime() bool {
	return c != nil && c.RuntimeMode == "container"
}

func (c *Config) TokenPath() string { return filepath.Join(c.DataDir, "device_token") }

func (c *Config) ActivationAuthorizationPath() string {
	return filepath.Join(c.DataDir, "activation-authorization.json")
}

func (c *Config) ActivationStatusPath() string {
	return filepath.Join(c.DataDir, "activation-status.json")
}

func (c *Config) ActivationResumePath() string {
	return filepath.Join(c.DataDir, "activation-resume")
}

// ADR-0082
func (c *Config) TokenState() (string, error) {
	token, err := ReadTokenFile(c.TokenPath())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read device token: %w", err)
	}
	return token, nil
}

// ADR-0082
func (c *Config) LoadToken() string {
	token, err := c.TokenState()
	if err != nil {
		return ""
	}
	return token
}

func (c *Config) SaveToken(token string) error {
	if err := WriteTokenFile(c.TokenPath(), token); err != nil {
		return fmt.Errorf("write token: %w", err)
	}
	return nil
}

// ADR-0082
func (c *Config) SaveProtectedToken(token string) error {
	if err := WriteProtectedTokenFile(c.TokenPath(), token); err != nil {
		return fmt.Errorf("write protected token: %w", err)
	}
	return nil
}

func (c *Config) AnchorStatePath() string { return filepath.Join(c.DataDir, "anchor_state") }

const maxAnchorStateBytes = 16

// ADR-0082
func (c *Config) LoadAnchorMonth() (string, error) {
	raw, err := atomicfile.ReadBounded(c.AnchorStatePath(), maxAnchorStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read anchor state: %w", err)
	}
	month := strings.TrimSpace(string(raw))
	if err := validateAnchorMonth(month); err != nil {
		return "", err
	}
	return month, nil
}

func (c *Config) SaveAnchorMonth(month string) error {
	if err := validateAnchorMonth(month); err != nil {
		return err
	}
	if err := atomicfile.WritePrivate(c.AnchorStatePath(), []byte(month)); err != nil {
		return fmt.Errorf("write anchor state: %w", err)
	}
	return nil
}

func (c *Config) AgentRoleStatePath() string { return filepath.Join(c.DataDir, "agent_role") }

const maxAgentRoleStateBytes = 16

// ADR-0082
func (c *Config) LoadAgentRole() (string, error) {
	raw, err := atomicfile.ReadBounded(c.AgentRoleStatePath(), maxAgentRoleStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read agent role state: %w", err)
	}
	role := strings.TrimSpace(string(raw))
	if err := validateAgentRole(role); err != nil {
		return "", err
	}
	return role, nil
}

func (c *Config) SaveAgentRole(role string) error {
	if err := validateAgentRole(role); err != nil {
		return err
	}
	if err := atomicfile.WritePrivate(c.AgentRoleStatePath(), []byte(role)); err != nil {
		return fmt.Errorf("write agent role state: %w", err)
	}
	return nil
}

func validateAgentRole(role string) error {
	if role != RoleActive && role != RoleStandby {
		return errors.New("agent role state must be active or standby")
	}
	return nil
}

func validateAnchorMonth(month string) error {
	parsed, err := time.Parse("2006-01", month)
	if err != nil || parsed.Format("2006-01") != month {
		return errors.New("anchor state must be a YYYY-MM calendar month")
	}
	return nil
}

func (c *Config) ResetStatePath() string { return filepath.Join(c.DataDir, "reset_baselines.json") }

func (c *Config) KnownDevicesPath() string { return filepath.Join(c.DataDir, "known_devices.json") }

// ADR-0082
func (c *Config) MeterMemoryPath() string { return filepath.Join(c.DataDir, "meter_memory.json") }

func (c *Config) LoadMeterMemory() (map[string]meterstate.Memory, error) {
	return meterstate.NewStore(c.MeterMemoryPath()).Load()
}

func (c *Config) SaveMeterMemory(m map[string]meterstate.Memory) error {
	return meterstate.NewStore(c.MeterMemoryPath()).Save(m)
}

// ADR-0082
func (c *Config) LoadResetBaselines() (map[string]resetstate.Baseline, error) {
	return resetstate.NewStore(c.ResetStatePath()).Load()
}

func (c *Config) SaveResetBaselines(m map[string]resetstate.Baseline) error {
	return resetstate.NewStore(c.ResetStatePath()).Save(m)
}
