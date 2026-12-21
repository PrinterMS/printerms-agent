package proto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/PrinterMS/printerms-agent/internal/tonerset"
)

const (
	KindCounters       = "counters"
	KindSupplies       = "supplies"
	KindStatus         = "status"
	KindAlerts         = "alerts"
	KindCapabilities   = "capabilities"
	KindHeartbeat      = "heartbeat"
	KindShadowCounters = "shadow_counters"
	KindEvidence       = "evidence"
)

const maxEvidenceReadings = 8

const (
	AlertSourcePrinterMIB   = "printer_mib"
	AlertSourceVendorScalar = "vendor_scalar"
	AlertSourceIPP          = "ipp"

	CapabilityMetricCounter = "counter"
	CapabilityMetricToner   = "toner"
	CapabilityMetricErrors  = "errors"

	CapabilityStateAvailable   = "available"
	CapabilityStatePartial     = "partial"
	CapabilityStateUnavailable = "unavailable"
	CapabilityStateError       = "error"

	CapabilitySourceStandardMIB       = "standard_mib"
	CapabilitySourceVendorMIB         = "vendor_mib"
	CapabilitySourceStandardAndVendor = "standard_and_vendor"
	CapabilitySourceStandardFallback  = "standard_fallback"
	CapabilitySourcePrinterMIB        = "printer_mib"
	CapabilitySourceHostResources     = "host_resources"
	CapabilitySourceCombined          = "combined"
	CapabilitySourceIPP               = "ipp"
	CapabilitySourceNone              = "none"

	CapabilityReasonAvailable              = "available"
	CapabilityReasonNoUsableValue          = "no_usable_value"
	CapabilityReasonCollectionError        = "collection_error"
	CapabilityReasonQualitativeOnly        = "qualitative_only"
	CapabilityReasonTonerIdentityAmbiguous = "toner_identity_ambiguous"
	CapabilityReasonSplitOnly              = "split_only"
	CapabilityReasonCounterUnitSheets      = "counter_unit_sheets"
	CapabilityReasonCounterUnitUnknown     = "counter_unit_unknown"
	CapabilityReasonCodeNotObserved        = "code_not_observed"
	CapabilityReasonAlertTableUnavailable  = "alert_table_unavailable"
	CapabilityReasonAlertTableTruncated    = "alert_table_truncated"

	CounterUnitImpressions = "impressions"
	CounterUnitSheets      = "sheets"
)

const (
	MaxBatchDevices = 1000
	// ADR-0097
	MaxStatusAlerts                     = 96
	MaxAgentHealthCount                 = 1_000_000
	MaxCounterIntervalCapabilityMinutes = 90 * 24 * 60
	MaxLocalCIDRs                       = 64
	MaxCounterRuleBytes                 = 96
	// ADR-0097
	MaxAgentHealthBytes int64 = 1 << 40
)

// ADR-0097
const MaxFutureClockSkew = 15 * time.Minute

type DeviceRef struct {
	Serial       string `json:"serial"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	Firmware     string `json:"firmware,omitempty"`
	IPAddress    string `json:"ip,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	MACAddress   string `json:"mac,omitempty"`
}

// ADR-0097
type CounterReading struct {
	Device        DeviceRef `json:"device"`
	CapturedAt    time.Time `json:"captured_at"`
	Total         *int64    `json:"total,omitempty"`
	TotalUnit     string    `json:"total_unit,omitempty"`
	Mono          *int64    `json:"mono,omitempty"`
	Color         *int64    `json:"color,omitempty"`
	Scan          *int64    `json:"scan,omitempty"`
	UptimeSec     *int64    `json:"uptime_sec,omitempty"`
	ResetDetected bool      `json:"reset_detected,omitempty"`
	HasSplit      bool      `json:"has_split,omitempty"`
	TotalIsMono   bool      `json:"total_is_mono,omitempty"`
	CounterRule   string    `json:"counter_rule,omitempty"`
}

// ADR-0097
type SupplyReading struct {
	Device      DeviceRef `json:"device"`
	CapturedAt  time.Time `json:"captured_at"`
	SupplyName  string    `json:"supply_name"`
	SupplyClass string    `json:"supply_class,omitempty"`
	Color       string    `json:"color,omitempty"`
	LevelPct    *int16    `json:"level_pct,omitempty"`
	LevelRaw    *int64    `json:"level_raw,omitempty"`
	MaxCapacity *int64    `json:"max_capacity,omitempty"`
	Unit        string    `json:"unit,omitempty"`
	Status      string    `json:"status,omitempty"`
}

type DeviceStatus struct {
	Device                DeviceRef     `json:"device"`
	CapturedAt            time.Time     `json:"captured_at"`
	DeviceStatus          string        `json:"device_status,omitempty"`
	Detail                string        `json:"detail,omitempty"`
	ErrorBits             string        `json:"error_bits,omitempty"`
	PageCountTotal        *int64        `json:"page_count_total,omitempty"`
	Alerts                []StatusAlert `json:"alerts,omitempty"`
	AlertsCollected       bool          `json:"alerts_collected,omitempty"`
	AlertSourcesCollected []string      `json:"alert_sources_collected,omitempty"`
}

// ADR-0097
type StatusAlert struct {
	Source      string `json:"source,omitempty"`
	Index       string `json:"index,omitempty"`
	Severity    int32  `json:"severity,omitempty"`
	Training    int32  `json:"training,omitempty"`
	Group       int32  `json:"group,omitempty"`
	Code        int32  `json:"code,omitempty"`
	Description string `json:"description,omitempty"`
}

type DeviceAlert struct {
	Device      DeviceRef `json:"device"`
	ObservedAt  time.Time `json:"observed_at"`
	Severity    string    `json:"severity,omitempty"`
	Code        string    `json:"code,omitempty"`
	Description string    `json:"description,omitempty"`
	AlertGroup  string    `json:"alert_group,omitempty"`
}

type CapabilityReading struct {
	Device            DeviceRef `json:"device"`
	CapturedAt        time.Time `json:"captured_at"`
	Metric            string    `json:"metric"`
	State             string    `json:"state"`
	Source            string    `json:"source"`
	Reason            string    `json:"reason"`
	DefinitionVersion string    `json:"definition_version"`
}

// ADR-0097
type AgentHealth struct {
	DiscoveryState                  string             `json:"discovery_state,omitempty"`
	CommandDeliveryProtocol         int                `json:"command_delivery_protocol,omitempty"`
	CommandDeliveryAck              string             `json:"command_delivery_ack,omitempty"`
	WorkAssignmentProtocol          int                `json:"work_assignment_protocol,omitempty"`
	DeviceWalkProtocol              int                `json:"device_walk_protocol,omitempty"`
	ModelDefinitionShadowProtocol   int                `json:"model_definition_shadow_protocol,omitempty"`
	UpdateManifestEnvelopeProtocol  int                `json:"update_manifest_envelope_protocol,omitempty"`
	ModelDefinitionEnvelopeProtocol int                `json:"model_definition_envelope_protocol,omitempty"`
	CounterIntervalMinMinutes       int                `json:"counter_interval_min_minutes,omitempty"`
	WorkAssignmentReady             bool               `json:"work_assignment_ready,omitempty"`
	SelfUpdateSupported             *bool              `json:"self_update_supported,omitempty"`
	DeviceCount                     *int               `json:"device_count,omitempty"`
	OutboxPendingBatches            *int               `json:"outbox_pending_batches,omitempty"`
	OutboxDeadLetterBatches         *int               `json:"outbox_dead_letter_batches,omitempty"`
	OutboxStoredBytes               *int64             `json:"outbox_stored_bytes,omitempty"`
	OutboxCapacityReached           *bool              `json:"outbox_capacity_reached,omitempty"`
	Update                          *AgentUpdateHealth `json:"update,omitempty"`
	LocalCIDRs                      []string           `json:"local_cidrs,omitempty"`

	SecurityProtocol      int      `json:"security_protocol,omitempty"`
	ScanRangePolicy       string   `json:"scan_range_policy,omitempty"`
	RejectedCIDRs         []string `json:"rejected_cidrs,omitempty"`
	RejectedCIDRsUnparsed *int     `json:"rejected_cidrs_unparsed,omitempty"`
	OutOfScopeDevices     *int     `json:"out_of_scope_devices,omitempty"`
	UpdateMode            string   `json:"update_mode,omitempty"`
	SNMPMinVersion        string   `json:"snmp_min_version,omitempty"`
	SNMPWeakV3Crypto      *bool    `json:"snmp_weak_v3_crypto,omitempty"`
	TokenStorage          string   `json:"token_storage,omitempty"`
	TokenDPAPIRead        *bool    `json:"token_dpapi_read,omitempty"`

	UnidentifiedPrinterProtocol int                   `json:"unidentified_printer_protocol,omitempty"`
	UnidentifiedPrinters        []UnidentifiedPrinter `json:"unidentified_printers,omitempty"`

	DesktopIntegrationProtocol int    `json:"desktop_integration_protocol,omitempty"`
	TrayIconState              string `json:"tray_icon_state,omitempty"`
	StatusShortcutState        string `json:"status_shortcut_state,omitempty"`

	EvidenceProtocol     int              `json:"evidence_protocol,omitempty"`
	BoundaryVersion      int              `json:"boundary_version,omitempty"`
	CollectionChannels   []string         `json:"collection_channels,omitempty"`
	CollectionFlags      *CollectionFlags `json:"collection_flags,omitempty"`
	LedgerState          string           `json:"ledger_state,omitempty"`
	EvidencePlanID       string           `json:"evidence_plan_id,omitempty"`
	EvidencePlanRejected *int             `json:"evidence_plan_rejected,omitempty"`
	EvidenceOutboxFull   *bool            `json:"evidence_outbox_full,omitempty"`
}

type CollectionFlags struct {
	EnterpriseSubtree    bool `json:"enterprise_subtree"`
	Labels               bool `json:"labels"`
	Survey               bool `json:"survey"`
	ReportPrinterAddress bool `json:"report_printer_address"`
}

type EvidenceHeartbeatResponse struct {
	Evidence           bool                       `json:"evidence,omitempty"`
	EvidencePlanDigest string                     `json:"evidence_plan_digest,omitempty"`
	Collection         *EvidenceCollectionControl `json:"collection,omitempty"`
}

type EvidenceCollectionControl struct {
	CountersEnabled *bool `json:"counters_enabled,omitempty"`
	LegacyCounters  *bool `json:"legacy_counters,omitempty"`
}

type EvidencePlan struct {
	Plan      int                  `json:"plan"`
	ID        string               `json:"id"`
	ExpiresAt time.Time            `json:"expires_at"`
	Default   EvidencePlanDefault  `json:"default"`
	Families  []EvidencePlanFamily `json:"families"`
	Devices   []EvidencePlanDevice `json:"devices"`
}

type EvidencePlanDefault struct {
	CadenceHours int      `json:"cadence_hours"`
	Survey       string   `json:"survey"`
	Channels     []string `json:"channels"`
}

type EvidencePlanFamily struct {
	Match        EvidencePlanMatch `json:"match"`
	SNMP         *EvidencePlanSNMP `json:"snmp,omitempty"`
	IPP          *EvidencePlanIPP  `json:"ipp,omitempty"`
	Web          *EvidencePlanWeb  `json:"web,omitempty"`
	Survey       string            `json:"survey,omitempty"`
	CadenceHours int               `json:"cadence_hours,omitempty"`
}

type EvidencePlanMatch struct {
	SysObjectID   string `json:"sys_object_id"`
	Model         string `json:"model,omitempty"`
	FirmwareToken string `json:"firmware_token,omitempty"`
}

type EvidencePlanSNMP struct {
	Walk []string `json:"walk,omitempty"`
	Skip []string `json:"skip,omitempty"`
}

type EvidencePlanIPP struct {
	Attributes []string `json:"attributes"`
}

type EvidencePlanWeb struct {
	Entries []string `json:"entries"`
}

type EvidencePlanDevice struct {
	Serial       string `json:"serial"`
	Resurvey     bool   `json:"resurvey"`
	CadenceHours int    `json:"cadence_hours,omitempty"`
}

const DesktopIntegrationProtocolVersion = 1

const (
	DesktopIntegrationOK     = "ok"
	DesktopIntegrationFailed = "failed"
)

var DesktopIntegrationStates = []string{DesktopIntegrationOK, DesktopIntegrationFailed}

const UnidentifiedPrinterProtocolVersion = 1

const MaxUnidentifiedPrinters = 64

type UnidentifiedPrinter struct {
	IPAddress    string    `json:"ip"`
	Manufacturer string    `json:"manufacturer,omitempty"`
	Model        string    `json:"model,omitempty"`
	Firmware     string    `json:"firmware,omitempty"`
	SysObjectID  string    `json:"sys_object_id,omitempty"`
	LastSeenAt   time.Time `json:"last_seen_at"`
}

const MaxSysObjectIDBytes = 128

const (
	PostureSecurityProtocol = 1
	MaxPostureRejectedCIDRs = 64
	MaxPostureCIDRBytes     = 64
	MaxPostureCount         = 100000
)

// ADR-0097
type AgentUpdateHealth struct {
	State            string `json:"state"`
	TargetVersion    string `json:"target_version"`
	ManifestSequence uint64 `json:"manifest_sequence"`
	FailureCode      string `json:"failure_code,omitempty"`
	FailureDetail    string `json:"failure_detail,omitempty"`
	NotBefore        string `json:"not_before,omitempty"`
}

const (
	UpdateStateSoakWaiting       = "soak_waiting"
	UpdateStateBlockedByPolicy   = "blocked_by_policy"
	UpdateDetailApprovalRequired = "approval_required"
)

// ADR-0097
type TelemetryBatch struct {
	AgentVersion   string                 `json:"agent_version,omitempty"`
	Platform       string                 `json:"platform,omitempty"`
	Architecture   string                 `json:"architecture,omitempty"`
	BatchID        string                 `json:"batch_id"`
	Kind           string                 `json:"kind"`
	CapturedAt     time.Time              `json:"captured_at,omitempty"`
	Counters       []CounterReading       `json:"counters,omitempty"`
	Supplies       []SupplyReading        `json:"supplies,omitempty"`
	Statuses       []DeviceStatus         `json:"statuses,omitempty"`
	Alerts         []DeviceAlert          `json:"alerts,omitempty"`
	Capabilities   []CapabilityReading    `json:"capabilities,omitempty"`
	ShadowCounters []ShadowCounterReading `json:"shadow_counters,omitempty"`
	Evidence       []json.RawMessage      `json:"evidence,omitempty"`
	Health         *AgentHealth           `json:"health,omitempty"`
}

func (b TelemetryBatch) DeviceCount() int {
	switch b.Kind {
	case KindCounters:
		return len(b.Counters)
	case KindSupplies:
		return len(b.Supplies)
	case KindStatus:
		return len(b.Statuses)
	case KindAlerts:
		return len(b.Alerts)
	case KindCapabilities:
		return len(b.Capabilities)
	case KindShadowCounters:
		return len(b.ShadowCounters)
	case KindEvidence:
		return len(b.Evidence)
	default:
		return 0
	}
}

func (b TelemetryBatch) Validate() error {
	if err := validateAgentPlatform(b.Platform, b.Architecture); err != nil {
		return err
	}
	if b.BatchID == "" {
		return fmt.Errorf("batch_id is required")
	}
	if b.Kind == KindHeartbeat {
		if len(b.Counters) > 0 || len(b.Supplies) > 0 || len(b.Statuses) > 0 ||
			len(b.Alerts) > 0 || len(b.Capabilities) > 0 || len(b.ShadowCounters) > 0 || len(b.Evidence) > 0 {
			return fmt.Errorf("heartbeat carries device telemetry")
		}
		return validateAgentHealth(b.Health)
	}
	if b.Health != nil {
		return fmt.Errorf("kind %q cannot carry agent health", b.Kind)
	}
	switch b.Kind {
	case KindCounters, KindSupplies, KindStatus, KindAlerts, KindCapabilities, KindShadowCounters, KindEvidence:
	default:
		return fmt.Errorf("unknown telemetry kind %q", b.Kind)
	}
	count := b.DeviceCount()
	if count == 0 {
		return fmt.Errorf("kind %q carries no device records", b.Kind)
	}
	if count > MaxBatchDevices {
		return fmt.Errorf("batch carries %d device records (max %d)", count, MaxBatchDevices)
	}
	if (b.Kind != KindCounters && len(b.Counters) > 0) ||
		(b.Kind != KindSupplies && len(b.Supplies) > 0) ||
		(b.Kind != KindStatus && len(b.Statuses) > 0) ||
		(b.Kind != KindAlerts && len(b.Alerts) > 0) ||
		(b.Kind != KindCapabilities && len(b.Capabilities) > 0) ||
		(b.Kind != KindShadowCounters && len(b.ShadowCounters) > 0) ||
		(b.Kind != KindEvidence && len(b.Evidence) > 0) {
		return fmt.Errorf("batch kind %q does not match its populated records", b.Kind)
	}
	return b.validateRecords()
}

func validateAgentPlatform(platform, architecture string) error {
	if platform == "" && architecture == "" {
		return nil
	}
	if (platform != "windows" && platform != "linux" && platform != "darwin") ||
		(architecture != "amd64" && architecture != "arm64") {
		return fmt.Errorf("agent platform or architecture is invalid")
	}
	return nil
}

func validateAgentHealth(health *AgentHealth) error {
	if health == nil {
		return nil
	}
	switch health.DiscoveryState {
	case "", "pending", "running", "partial", "complete", "paused":
	default:
		return fmt.Errorf("health.discovery_state is invalid")
	}
	if health.CommandDeliveryProtocol < 0 || health.CommandDeliveryProtocol > 1 {
		return fmt.Errorf("health command delivery capability is invalid")
	}
	if health.CommandDeliveryAck != "" {
		_, err := hex.DecodeString(health.CommandDeliveryAck)
		if health.CommandDeliveryProtocol != 1 || len(health.CommandDeliveryAck) != 32 || err != nil {
			return fmt.Errorf("health command delivery acknowledgement is invalid")
		}
	}
	if health.WorkAssignmentProtocol < 0 || health.WorkAssignmentProtocol > 1 || (health.WorkAssignmentReady && health.WorkAssignmentProtocol != 1) {
		return fmt.Errorf("health work assignment capability is invalid")
	}
	if health.DeviceWalkProtocol < 0 || health.DeviceWalkProtocol > 1 {
		return fmt.Errorf("health device walk capability is invalid")
	}
	if health.ModelDefinitionShadowProtocol < 0 || health.ModelDefinitionShadowProtocol > ShadowProtocol {
		return fmt.Errorf("health shadow model definition capability is invalid")
	}
	if health.CounterIntervalMinMinutes < 0 || health.CounterIntervalMinMinutes > MaxCounterIntervalCapabilityMinutes {
		return fmt.Errorf("health counter interval capability is invalid")
	}
	for _, count := range []struct {
		name  string
		value *int
	}{
		{"device_count", health.DeviceCount},
		{"outbox_pending_batches", health.OutboxPendingBatches},
		{"outbox_dead_letter_batches", health.OutboxDeadLetterBatches},
	} {
		if count.value != nil && (*count.value < 0 || *count.value > MaxAgentHealthCount) {
			return fmt.Errorf("health.%s must be between 0 and %d", count.name, MaxAgentHealthCount)
		}
	}
	if health.OutboxStoredBytes != nil && (*health.OutboxStoredBytes < 0 || *health.OutboxStoredBytes > MaxAgentHealthBytes) {
		return fmt.Errorf("health.outbox_stored_bytes must be between 0 and %d", MaxAgentHealthBytes)
	}
	if err := validateAgentUpdateHealth(health.Update); err != nil {
		return err
	}
	if err := validateUnidentifiedPrinters(health); err != nil {
		return err
	}
	if err := validateDesktopIntegration(health); err != nil {
		return err
	}
	return validateLocalCIDRs(health.LocalCIDRs)
}

func validateDesktopIntegration(health *AgentHealth) error {
	if health.DesktopIntegrationProtocol < 0 || health.DesktopIntegrationProtocol > DesktopIntegrationProtocolVersion {
		return fmt.Errorf("health desktop integration capability is invalid")
	}
	for _, state := range []string{health.TrayIconState, health.StatusShortcutState} {
		if state == "" {
			continue
		}
		if health.DesktopIntegrationProtocol != DesktopIntegrationProtocolVersion || !slices.Contains(DesktopIntegrationStates, state) {
			return fmt.Errorf("health desktop integration state is invalid")
		}
	}
	return nil
}

func validateUnidentifiedPrinters(health *AgentHealth) error {
	if health.UnidentifiedPrinterProtocol < 0 || health.UnidentifiedPrinterProtocol > UnidentifiedPrinterProtocolVersion {
		return fmt.Errorf("health unidentified printer capability is invalid")
	}
	if len(health.UnidentifiedPrinters) == 0 {
		return nil
	}
	if health.UnidentifiedPrinterProtocol != UnidentifiedPrinterProtocolVersion || len(health.UnidentifiedPrinters) > MaxUnidentifiedPrinters {
		return fmt.Errorf("health.unidentified_printers is invalid")
	}
	seen := make(map[string]bool, len(health.UnidentifiedPrinters))
	for _, printer := range health.UnidentifiedPrinters {
		address, err := netip.ParseAddr(printer.IPAddress)
		if err != nil || !address.Is4() || address.String() != printer.IPAddress || seen[printer.IPAddress] {
			return fmt.Errorf("health.unidentified_printers address is invalid")
		}
		seen[printer.IPAddress] = true
		if !ValidSysObjectID(printer.SysObjectID) || printer.LastSeenAt.IsZero() {
			return fmt.Errorf("health.unidentified_printers identity is invalid")
		}
		for _, text := range []struct {
			value string
			limit int
		}{
			{printer.Manufacturer, maxManufacturerBytes},
			{printer.Model, maxModelBytes},
			{printer.Firmware, maxFirmwareBytes},
		} {
			if len(text.value) > text.limit || SanitizeIdentityText(text.value, text.limit) != text.value {
				return fmt.Errorf("health.unidentified_printers text is invalid")
			}
		}
	}
	return nil
}

func ValidSysObjectID(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > MaxSysObjectIDBytes || !strings.HasPrefix(value, "1.3.6.1.4.1.") {
		return false
	}
	for _, arc := range strings.Split(value, ".") {
		if arc == "" || strings.Trim(arc, "0123456789") != "" || (len(arc) > 1 && arc[0] == '0') {
			return false
		}
	}
	return true
}

func validateLocalCIDRs(items []string) error {
	if len(items) > MaxLocalCIDRs {
		return fmt.Errorf("health.local_cidrs carries more than %d ranges", MaxLocalCIDRs)
	}
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		if !canonicalScanRange(item) || seen[item] {
			return fmt.Errorf("health.local_cidrs is invalid")
		}
		seen[item] = true
	}
	return nil
}

func canonicalScanRange(item string) bool {
	if address, err := netip.ParseAddr(item); err == nil {
		return address.Is4() && address.String() == item
	}
	prefix, err := netip.ParsePrefix(item)
	return err == nil && prefix.Addr().Is4() && prefix.Bits() >= 16 && prefix == prefix.Masked() && prefix.String() == item
}

func validateAgentUpdateHealth(update *AgentUpdateHealth) error {
	if update == nil {
		return nil
	}
	validStates := map[string]bool{
		"manifest_verified": true, "update_required": true, "candidate_staged": true,
		"installing": true, "probation": true, "succeeded": true, "failed": true, "rolled_back": true,
		UpdateStateBlockedByPolicy: true, UpdateStateSoakWaiting: true,
	}
	if !validStates[update.State] {
		return fmt.Errorf("health.update.state is invalid")
	}
	if len(update.TargetVersion) < 5 || len(update.TargetVersion) > 80 ||
		strings.TrimSpace(update.TargetVersion) != update.TargetVersion || strings.HasPrefix(update.TargetVersion, "v") ||
		containsControlText(update.TargetVersion) || strings.ContainsAny(update.TargetVersion, " \t\r\n") {
		return fmt.Errorf("health.update.target_version is invalid")
	}
	if update.ManifestSequence == 0 || update.ManifestSequence > uint64(1<<63-1) {
		return fmt.Errorf("health.update.manifest_sequence is invalid")
	}
	validFailures := map[string]bool{
		"manifest_fetch": true, "manifest_verify": true, "version_invalid": true,
		"artifact_download": true, "artifact_integrity": true, "install": true,
		"probation": true, "rollback": true,
	}
	if update.State == "failed" {
		if !validFailures[update.FailureCode] {
			return fmt.Errorf("health.update.failure_code is invalid")
		}
	} else if update.FailureCode != "" {
		return fmt.Errorf("health.update.failure_code is only valid for failed state")
	}
	if update.NotBefore != "" {
		if update.State != UpdateStateSoakWaiting {
			return fmt.Errorf("health.update.not_before is only valid for soak_waiting state")
		}
		if len(update.NotBefore) > 64 {
			return fmt.Errorf("health.update.not_before is invalid")
		}
		if _, err := time.Parse(time.RFC3339Nano, update.NotBefore); err != nil {
			return fmt.Errorf("health.update.not_before is invalid")
		}
	}
	switch {
	case update.FailureDetail == "":
	case update.FailureDetail == UpdateDetailApprovalRequired:
		if update.State != UpdateStateBlockedByPolicy || update.FailureCode != "" {
			return fmt.Errorf("health.update.failure_detail is invalid")
		}
	case update.FailureCode == "" || !validUpdateFailureDetails[update.FailureDetail]:
		return fmt.Errorf("health.update.failure_detail is invalid")
	}
	return nil
}

var validUpdateFailureDetails = map[string]bool{
	"dns": true, "connect": true, "tls": true, "proxy": true, "proxy_auth": true,
	"http_403": true, "http_404": true, "http_5xx": true, "http_other": true, "timeout": true,
	"redirect_refused": true, "size": true, "sha256": true, "disk_full": true, "access_denied": true,
	"file_locked": true, "service_stop_timeout": true, "helper_missing": true, "helper_timeout": true, "helper_rejected": true,
	"signature": true, "other": true,
}

func (b TelemetryBatch) validateRecords() error {
	switch b.Kind {
	case KindCounters:
		return validateCounterRecords(b.Counters)
	case KindSupplies:
		return validateSupplyRecords(b.Supplies)
	case KindStatus:
		return validateStatusRecords(b.Statuses)
	case KindAlerts:
		return validateAlertRecords(b.Alerts)
	case KindShadowCounters:
		return validateShadowCounterRecords(b.ShadowCounters)
	case KindCapabilities:
		return validateCapabilityRecords(b.Capabilities)
	case KindEvidence:
		return validateEvidenceRecords(b.Evidence)
	}
	return nil
}

// ADR-0648
func validateEvidenceRecords(readings []json.RawMessage) error {
	if len(readings) > maxEvidenceReadings {
		return fmt.Errorf("evidence batch carries %d readings (max %d)", len(readings), maxEvidenceReadings)
	}
	for i, raw := range readings {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) < 2 || trimmed[0] != '{' || !json.Valid(trimmed) {
			return fmt.Errorf("evidence %d is not a JSON object", i)
		}
	}
	return nil
}

func validateDeviceRef(ref DeviceRef) error {
	if strings.TrimSpace(ref.Serial) == "" {
		return fmt.Errorf("device serial is required")
	}
	if ref.Serial != strings.TrimSpace(ref.Serial) {
		return fmt.Errorf("device serial must be trimmed")
	}
	if len(ref.Serial) > 256 {
		return fmt.Errorf("device serial exceeds 256 bytes")
	}
	if len(ref.Manufacturer) > maxManufacturerBytes || len(ref.Model) > maxModelBytes || len(ref.Firmware) > maxFirmwareBytes ||
		len(ref.IPAddress) > 64 || len(ref.Hostname) > maxHostnameBytes || len(ref.MACAddress) > 64 {
		return fmt.Errorf("device identity exceeds field limits")
	}
	for _, value := range []string{ref.Serial, ref.Manufacturer, ref.Model, ref.Firmware, ref.IPAddress, ref.Hostname, ref.MACAddress} {
		if containsControlText(value) {
			return fmt.Errorf("device identity contains control characters")
		}
	}
	return nil
}

func validateNonNegativeCounter(name string, value *int64) error {
	if value != nil && *value < 0 {
		return fmt.Errorf("%s cannot be negative", name)
	}
	return nil
}

func validateCapturedAt(value time.Time) error {
	if value.IsZero() {
		return fmt.Errorf("capture time is required")
	}
	if value.After(time.Now().Add(MaxFutureClockSkew)) {
		return fmt.Errorf("capture time is too far in the future")
	}
	return nil
}

func validateCounterRecords(records []CounterReading) error {
	seenDevices := make(map[string]struct{}, len(records))
	for i := range records {
		r := &records[i]
		if err := validateDeviceRef(r.Device); err != nil {
			return fmt.Errorf("counter %d: %w", i, err)
		}
		if err := validateCapturedAt(r.CapturedAt); err != nil {
			return fmt.Errorf("counter %d: %w", i, err)
		}
		if _, duplicate := seenDevices[r.Device.Serial]; duplicate {
			return fmt.Errorf("counter %d duplicates a device snapshot", i)
		}
		seenDevices[r.Device.Serial] = struct{}{}
		for _, counter := range []struct {
			name  string
			value *int64
		}{
			{"total", r.Total}, {"mono", r.Mono}, {"color", r.Color}, {"scan", r.Scan}, {"uptime_sec", r.UptimeSec},
		} {
			if err := validateNonNegativeCounter(counter.name, counter.value); err != nil {
				return fmt.Errorf("counter %d: %w", i, err)
			}
		}
		if r.TotalUnit != "" && r.TotalUnit != CounterUnitImpressions && r.TotalUnit != CounterUnitSheets {
			return fmt.Errorf("counter %d contains an unknown total unit", i)
		}
		if r.Total == nil && r.TotalUnit != "" {
			return fmt.Errorf("counter %d has a total unit without a total", i)
		}
		if len(r.CounterRule) > MaxCounterRuleBytes {
			return fmt.Errorf("counter %d counter_rule exceeds %d bytes", i, MaxCounterRuleBytes)
		}
		if err := validateCertifiedMonoTotal(r.Total, r.TotalUnit, r.Mono, r.Color, r.HasSplit, r.TotalIsMono); err != nil {
			return fmt.Errorf("counter %d: %w", i, err)
		}
	}
	return nil
}

func validateSupplyRecords(records []SupplyReading) error {
	for i := range records {
		r := &records[i]
		if err := validateDeviceRef(r.Device); err != nil {
			return fmt.Errorf("supply %d: %w", i, err)
		}
		if err := validateCapturedAt(r.CapturedAt); err != nil {
			return fmt.Errorf("supply %d: %w", i, err)
		}
		if strings.TrimSpace(r.SupplyName) == "" || len(r.SupplyName) > 256 {
			return fmt.Errorf("supply %d: supply_name is required and limited to 256 bytes", i)
		}
		if len(r.SupplyClass) > 64 || len(r.Color) > 64 || len(r.Unit) > 64 || len(r.Status) > 64 {
			return fmt.Errorf("supply %d: metadata exceeds field limits", i)
		}
		if !validSupplyClass(r.SupplyClass) {
			return fmt.Errorf("supply %d: unknown supply_class", i)
		}
		if !validSupplyStatus(r.Status) {
			return fmt.Errorf("supply %d: unknown status", i)
		}
		if r.LevelPct != nil && (*r.LevelPct < 0 || *r.LevelPct > 100) {
			return fmt.Errorf("supply %d: level_pct must be between 0 and 100", i)
		}
		if r.LevelPct != nil && r.Status != supplyStatusForPct(*r.LevelPct) {
			return fmt.Errorf("supply %d: status contradicts level_pct", i)
		}
		if r.LevelRaw != nil && *r.LevelRaw < 0 {
			return fmt.Errorf("supply %d: level_raw cannot be negative", i)
		}
		if r.MaxCapacity != nil && *r.MaxCapacity <= 0 {
			return fmt.Errorf("supply %d: max_capacity must be positive", i)
		}
	}
	return validateSupplySnapshotShapes(records)
}

func validateStatusRecords(records []DeviceStatus) error {
	seenDevices := make(map[string]struct{}, len(records))
	for i := range records {
		r := &records[i]
		if err := validateDeviceRef(r.Device); err != nil {
			return fmt.Errorf("status %d: %w", i, err)
		}
		if err := validateCapturedAt(r.CapturedAt); err != nil {
			return fmt.Errorf("status %d: %w", i, err)
		}
		if _, duplicate := seenDevices[r.Device.Serial]; duplicate {
			return fmt.Errorf("status %d duplicates a device snapshot", i)
		}
		seenDevices[r.Device.Serial] = struct{}{}
		if r.PageCountTotal != nil && *r.PageCountTotal < 0 {
			return fmt.Errorf("status %d: page_count_total cannot be negative", i)
		}
		if len(r.DeviceStatus) > 64 || len(r.Detail) > 1024 || len(r.ErrorBits) > 512 || len(r.Alerts) > MaxStatusAlerts {
			return fmt.Errorf("status %d exceeds field limits", i)
		}
		if !validDeviceStatus(r.DeviceStatus) {
			return fmt.Errorf("status %d contains an unknown device status", i)
		}
		if err := validateErrorBits(r.ErrorBits); err != nil {
			return fmt.Errorf("status %d: %w", i, err)
		}
		if containsControlText(r.Detail) {
			return fmt.Errorf("status %d detail contains control characters", i)
		}
		if len(r.AlertSourcesCollected) > 4 {
			return fmt.Errorf("status %d has too many completed alert sources", i)
		}
		seenSources := make(map[string]struct{}, len(r.AlertSourcesCollected))
		for _, source := range r.AlertSourcesCollected {
			if !validAlertSource(source) {
				return fmt.Errorf("status %d has unknown completed alert source", i)
			}
			if _, exists := seenSources[source]; exists {
				return fmt.Errorf("status %d has duplicate completed alert source", i)
			}
			seenSources[source] = struct{}{}
		}
		seenAlerts := make(map[string]struct{}, len(r.Alerts))
		for j := range r.Alerts {
			alert := &r.Alerts[j]
			source := alert.Source
			if source == "" {
				source = AlertSourcePrinterMIB
			}
			if !validAlertSource(source) || len(alert.Index) > 128 || len(alert.Description) > 1024 {
				return fmt.Errorf("status %d alert %d exceeds field limits", i, j)
			}
			if alert.Severity < 0 || alert.Training < 0 || alert.Group < 0 || alert.Code < 0 {
				return fmt.Errorf("status %d alert %d contains a negative enum", i, j)
			}
			if strings.TrimSpace(alert.Index) != alert.Index || containsControlText(alert.Index) ||
				containsControlText(alert.Description) {
				return fmt.Errorf("status %d alert %d contains unsafe text", i, j)
			}
			if source != AlertSourcePrinterMIB {
				if alert.Index == "" {
					return fmt.Errorf("status %d alert %d requires a source index", i, j)
				}
				if _, complete := seenSources[source]; !complete {
					return fmt.Errorf("status %d alert %d belongs to an incomplete source", i, j)
				}
			}
			if alert.Index == "" && alert.Severity == 0 && alert.Training == 0 && alert.Group == 0 &&
				alert.Code == 0 && alert.Description == "" {
				return fmt.Errorf("status %d alert %d carries no signal", i, j)
			}
			identity := alertSnapshotIdentity(source, *alert)
			if _, duplicate := seenAlerts[identity]; duplicate {
				return fmt.Errorf("status %d alert %d duplicates an alert identity", i, j)
			}
			seenAlerts[identity] = struct{}{}
		}
	}
	return nil
}

func validateAlertRecords(records []DeviceAlert) error {
	for i := range records {
		if err := validateDeviceRef(records[i].Device); err != nil {
			return fmt.Errorf("alert %d: %w", i, err)
		}
		if err := validateCapturedAt(records[i].ObservedAt); err != nil {
			return fmt.Errorf("alert %d: %w", i, err)
		}
	}
	return nil
}

func validateShadowCounterRecords(records []ShadowCounterReading) error {
	seen := make(map[string]struct{}, len(records))
	for i := range records {
		r := &records[i]
		if err := validateDeviceRef(r.Device); err != nil {
			return fmt.Errorf("shadow counter %d: %w", i, err)
		}
		if err := validateCapturedAt(r.CapturedAt); err != nil {
			return fmt.Errorf("shadow counter %d: %w", i, err)
		}
		key := r.Device.Serial + "\x00" + r.DefinitionID
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("shadow counter %d duplicates a device definition", i)
		}
		seen[key] = struct{}{}
		if err := r.validate(); err != nil {
			return fmt.Errorf("shadow counter %d: %w", i, err)
		}
	}
	return nil
}

func validateCapabilityRecords(records []CapabilityReading) error {
	seenMetrics := make(map[string]struct{}, len(records))
	for i := range records {
		r := &records[i]
		if err := validateDeviceRef(r.Device); err != nil {
			return fmt.Errorf("capability %d: %w", i, err)
		}
		if err := validateCapturedAt(r.CapturedAt); err != nil {
			return fmt.Errorf("capability %d: %w", i, err)
		}
		identity := r.Device.Serial + "\x00" + r.Metric
		if _, duplicate := seenMetrics[identity]; duplicate {
			return fmt.Errorf("capability %d duplicates a device metric", i)
		}
		seenMetrics[identity] = struct{}{}
		if !validCapabilityMetric(r.Metric) || !validCapabilityState(r.State) ||
			!validCapabilitySource(r.Source) || !validCapabilityReason(r.Reason) {
			return fmt.Errorf("capability %d contains an unknown enum", i)
		}
		if !validCapabilityCombination(*r) {
			return fmt.Errorf("capability %d contains an invalid metric/state/source/reason combination", i)
		}
		if r.DefinitionVersion == "" || len(r.DefinitionVersion) > 64 {
			return fmt.Errorf("capability %d definition_version is required and limited to 64 bytes", i)
		}
	}
	return nil
}

type supplySnapshotShape struct {
	device      DeviceRef
	capturedAt  time.Time
	identities  map[string]struct{}
	tonerCount  int
	tonerColors tonerset.Set
}

func validateSupplySnapshotShapes(readings []SupplyReading) error {
	snapshots := make(map[string]*supplySnapshotShape)
	for i := range readings {
		reading := &readings[i]
		shape, exists := snapshots[reading.Device.Serial]
		if !exists {
			shape = &supplySnapshotShape{
				device: reading.Device, capturedAt: reading.CapturedAt,
				identities: map[string]struct{}{},
			}
			snapshots[reading.Device.Serial] = shape
		} else if shape.device != reading.Device || !shape.capturedAt.Equal(reading.CapturedAt) {
			return fmt.Errorf("supply %d does not belong to one coherent device capture", i)
		}
		identity := strings.ToLower(strings.TrimSpace(reading.SupplyClass)) + "\x00" +
			strings.ToLower(strings.TrimSpace(reading.Color)) + "\x00" +
			strings.ToLower(strings.TrimSpace(reading.SupplyName))
		if _, duplicate := shape.identities[identity]; duplicate {
			return fmt.Errorf("supply %d duplicates a supply identity in the same capture", i)
		}
		shape.identities[identity] = struct{}{}
		if reading.SupplyClass == "" || reading.SupplyClass == "toner" {
			shape.tonerCount++
			shape.tonerColors.Add(tonerset.Canonical(reading.Color))
		}
	}
	for serial, shape := range snapshots {
		if shape.tonerCount == 0 {
			return fmt.Errorf("supply snapshot for %q contains no toner", serial)
		}
		if shape.tonerColors.HasChromatic() && !shape.tonerColors.KCMY() {
			return fmt.Errorf("supply snapshot for %q has an incomplete K/C/M/Y toner set", serial)
		}
	}
	return nil
}

func validSupplyClass(value string) bool {
	switch value {
	case "", "toner", "drum", "fuser", "waste", "other":
		return true
	default:
		return false
	}
}

func validSupplyStatus(value string) bool {
	switch value {
	case "ok", "low", "out", "some", "unknown":
		return true
	default:
		return false
	}
}

func supplyStatusForPct(value int16) string {
	switch {
	case value == 0:
		return "out"
	case value <= 10:
		return "low"
	default:
		return "ok"
	}
}

func validateCertifiedMonoTotal(total *int64, totalUnit string, mono, color *int64, hasSplit, totalIsMono bool) error {
	if !totalIsMono {
		return nil
	}
	if hasSplit {
		return fmt.Errorf("total_is_mono cannot coexist with explicit split evidence")
	}
	if total == nil {
		return fmt.Errorf("total_is_mono requires total")
	}
	if totalUnit != CounterUnitImpressions {
		return fmt.Errorf("total_is_mono requires an impressions total unit")
	}
	if color != nil && *color != 0 {
		return fmt.Errorf("total_is_mono contradicts a non-zero color counter")
	}
	if mono != nil && *mono != *total {
		return fmt.Errorf("total_is_mono contradicts the mono counter")
	}
	return nil
}

func validAlertSource(source string) bool {
	return source == AlertSourcePrinterMIB || source == AlertSourceVendorScalar || source == AlertSourceIPP
}

func validDeviceStatus(value string) bool {
	switch value {
	case "", "other", "unknown", "idle", "printing", "warmup", "processing", "stopped":
		return true
	default:
		return false
	}
}

var errorBitPositions = map[string]int{
	"lowPaper": 0, "noPaper": 1, "lowToner": 2, "noToner": 3, "doorOpen": 4,
	"jammed": 5, "offline": 6, "serviceRequested": 7, "inputTrayMissing": 8,
	"outputTrayMissing": 9, "markerSupplyMissing": 10, "outputNearFull": 11,
	"outputFull": 12, "inputTrayEmpty": 13, "overduePreventMaint": 14,
}

func validateErrorBits(value string) error {
	if value == "" {
		return nil
	}
	previous := -1
	for _, bit := range strings.Split(value, ",") {
		position, ok := errorBitPositions[bit]
		if !ok {
			return fmt.Errorf("error_bits contains an unknown value")
		}
		if position <= previous {
			return fmt.Errorf("error_bits is duplicated or not in canonical order")
		}
		previous = position
	}
	return nil
}

func alertSnapshotIdentity(source string, alert StatusAlert) string {
	if alert.Index != "" {
		return source + "\x00" + strings.ToLower(alert.Index)
	}
	return fmt.Sprintf("%s\x00%d\x00%d\x00%d\x00%d\x00%s", source, alert.Severity, alert.Training,
		alert.Group, alert.Code, alert.Description)
}

func containsControlText(value string) bool {
	return strings.IndexFunc(value, unicode.IsControl) >= 0
}

func validCapabilityMetric(value string) bool {
	return value == CapabilityMetricCounter || value == CapabilityMetricToner || value == CapabilityMetricErrors
}

func validCapabilityState(value string) bool {
	return value == CapabilityStateAvailable || value == CapabilityStatePartial ||
		value == CapabilityStateUnavailable || value == CapabilityStateError
}

func validCapabilitySource(value string) bool {
	switch value {
	case CapabilitySourceStandardMIB, CapabilitySourceVendorMIB, CapabilitySourceStandardAndVendor,
		CapabilitySourceStandardFallback, CapabilitySourcePrinterMIB, CapabilitySourceHostResources,
		CapabilitySourceCombined, CapabilitySourceIPP, CapabilitySourceNone:
		return true
	default:
		return false
	}
}

func validCapabilityReason(value string) bool {
	switch value {
	case CapabilityReasonAvailable, CapabilityReasonNoUsableValue, CapabilityReasonCollectionError,
		CapabilityReasonQualitativeOnly, CapabilityReasonTonerIdentityAmbiguous,
		CapabilityReasonSplitOnly, CapabilityReasonCodeNotObserved,
		CapabilityReasonCounterUnitSheets, CapabilityReasonCounterUnitUnknown,
		CapabilityReasonAlertTableUnavailable,
		CapabilityReasonAlertTableTruncated:
		return true
	default:
		return false
	}
}

var capabilityStateReasons = map[string]map[string]bool{
	CapabilityStateAvailable:   {CapabilityReasonAvailable: true},
	CapabilityStateUnavailable: {CapabilityReasonNoUsableValue: true},
	CapabilityStateError:       {CapabilityReasonCollectionError: true},
	CapabilityStatePartial: {
		CapabilityReasonQualitativeOnly: true, CapabilityReasonTonerIdentityAmbiguous: true,
		CapabilityReasonSplitOnly: true, CapabilityReasonCodeNotObserved: true,
		CapabilityReasonCounterUnitSheets: true, CapabilityReasonCounterUnitUnknown: true,
		CapabilityReasonAlertTableUnavailable: true, CapabilityReasonAlertTableTruncated: true,
	},
}

type capabilityMetricRule struct {
	sources map[string]bool
	reasons map[string]bool
}

var capabilityMetricRules = map[string]capabilityMetricRule{
	CapabilityMetricCounter: {
		sources: map[string]bool{
			CapabilitySourceStandardMIB: true, CapabilitySourceVendorMIB: true, CapabilitySourceStandardAndVendor: true,
			CapabilitySourceIPP: true, CapabilitySourceNone: true,
		},
		reasons: map[string]bool{
			CapabilityReasonAvailable: true, CapabilityReasonNoUsableValue: true, CapabilityReasonCollectionError: true,
			CapabilityReasonSplitOnly: true, CapabilityReasonCounterUnitSheets: true, CapabilityReasonCounterUnitUnknown: true,
		},
	},
	CapabilityMetricToner: {
		sources: map[string]bool{
			CapabilitySourceStandardMIB: true, CapabilitySourceVendorMIB: true, CapabilitySourceStandardFallback: true,
			CapabilitySourceIPP: true, CapabilitySourceNone: true,
		},
		reasons: map[string]bool{
			CapabilityReasonAvailable: true, CapabilityReasonNoUsableValue: true, CapabilityReasonCollectionError: true,
			CapabilityReasonQualitativeOnly: true, CapabilityReasonTonerIdentityAmbiguous: true,
		},
	},
	CapabilityMetricErrors: {
		sources: map[string]bool{
			CapabilitySourcePrinterMIB: true, CapabilitySourceHostResources: true, CapabilitySourceVendorMIB: true,
			CapabilitySourceCombined: true, CapabilitySourceIPP: true, CapabilitySourceNone: true,
		},
		reasons: map[string]bool{
			CapabilityReasonAvailable: true, CapabilityReasonNoUsableValue: true, CapabilityReasonCollectionError: true,
			CapabilityReasonCodeNotObserved: true, CapabilityReasonAlertTableUnavailable: true,
			CapabilityReasonAlertTableTruncated: true,
		},
	},
}

func validCapabilityCombination(reading CapabilityReading) bool {
	if !capabilityStateReasons[reading.State][reading.Reason] {
		return false
	}
	rule, known := capabilityMetricRules[reading.Metric]
	return known && rule.sources[reading.Source] && rule.reasons[reading.Reason]
}

type EnrollRequest struct {
	WorkAssignmentProtocol int    `json:"work_assignment_protocol,omitempty"`
	Code                   string `json:"code"`
	AgentVersion           string `json:"agent_version,omitempty"`
	Hostname               string `json:"hostname,omitempty"`
	Platform               string `json:"platform,omitempty"`
	Architecture           string `json:"architecture,omitempty"`
}

type EnrollResponse struct {
	AgentID     string `json:"agent_id"`
	Token       string `json:"token"`
	TokenPrefix string `json:"token_prefix"`
}

// ADR-0097
type DeviceAuthorizationRequest struct {
	WorkAssignmentProtocol int      `json:"work_assignment_protocol,omitempty"`
	InstallTicket          string   `json:"install_ticket,omitempty"`
	InstallToken           string   `json:"install_token,omitempty"`
	DeviceCode             string   `json:"device_code,omitempty"`
	UserCode               string   `json:"user_code,omitempty"`
	AgentVersion           string   `json:"agent_version,omitempty"`
	Hostname               string   `json:"hostname"`
	Platform               string   `json:"platform"`
	Architecture           string   `json:"architecture"`
	LocalSubnets           []string `json:"local_subnets,omitempty"`
	RequestedCIDRs         []string `json:"requested_cidrs,omitempty"`
}

type DeviceAuthorizationResponse struct {
	DeviceCode      string    `json:"device_code"`
	UserCode        string    `json:"user_code"`
	ExpiresAt       time.Time `json:"expires_at"`
	IntervalSeconds int       `json:"interval_seconds"`
	AutoApproved    bool      `json:"auto_approved,omitempty"`
}

type DeviceAuthorizationTokenRequest struct {
	DeviceCode string `json:"device_code"`
}

type DeviceAuthorizationTokenResponse struct {
	Status           string `json:"status"`
	AgentID          string `json:"agent_id,omitempty"`
	Token            string `json:"token,omitempty"`
	TokenPrefix      string `json:"token_prefix,omitempty"`
	OrganizationName string `json:"organization_name,omitempty"`
	NetworkName      string `json:"network_name,omitempty"`
	NodeName         string `json:"node_name,omitempty"`
}
