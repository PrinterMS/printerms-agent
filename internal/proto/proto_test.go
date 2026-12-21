package proto

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestValidateRejectsCrossKindContamination(t *testing.T) {
	batch := TelemetryBatch{
		BatchID: "batch-1", Kind: KindCounters,
		Counters: []CounterReading{{Device: DeviceRef{Serial: "SERIAL-1"}}},
		Statuses: []DeviceStatus{{Device: DeviceRef{Serial: "SERIAL-1"}}},
	}
	if err := batch.Validate(); err == nil {
		t.Fatal("cross-kind records were accepted")
	}
}

func TestValidateRejectsImpossibleTelemetryValues(t *testing.T) {
	negative := int64(-1)
	badPct := int16(101)
	now := time.Now()
	tests := []TelemetryBatch{
		{BatchID: "counter", Kind: KindCounters, Counters: []CounterReading{{Device: DeviceRef{Serial: "S1"}, CapturedAt: now, Total: &negative}}},
		{BatchID: "supply", Kind: KindSupplies, Supplies: []SupplyReading{{Device: DeviceRef{Serial: "S1"}, CapturedAt: now, SupplyName: "Black Toner", LevelPct: &badPct}}},
		{BatchID: "status", Kind: KindStatus, Statuses: []DeviceStatus{{Device: DeviceRef{Serial: "S1"}, CapturedAt: now, PageCountTotal: &negative}}},
	}
	for i := range tests {
		if err := tests[i].Validate(); err == nil {
			t.Fatalf("invalid telemetry case %d was accepted", i)
		}
	}
}

func TestValidateRejectsFutureCaptureTime(t *testing.T) {
	future := time.Now().Add(MaxFutureClockSkew + time.Minute)
	batch := TelemetryBatch{
		BatchID: "future", Kind: KindCounters,
		Counters: []CounterReading{{Device: DeviceRef{Serial: "S1"}, CapturedAt: future}},
	}
	if err := batch.Validate(); err == nil {
		t.Fatal("future capture time was accepted")
	}
}

func TestValidateRejectsAmbiguousDeviceIdentity(t *testing.T) {
	tests := []DeviceRef{
		{Serial: " SERIAL-1"},
		{Serial: "SERIAL-1", Manufacturer: "ACME\nInjected"},
		{Serial: "SERIAL\x00-1"},
	}
	for _, device := range tests {
		total := int64(1)
		batch := TelemetryBatch{
			BatchID: "identity", Kind: KindCounters,
			Counters: []CounterReading{{Device: device, CapturedAt: time.Now(), Total: &total}},
		}
		if err := batch.Validate(); err == nil {
			t.Fatalf("Validate() accepted ambiguous identity %+v", device)
		}
	}
}

func TestValidateRejectsDuplicateAuthoritativeDeviceSnapshots(t *testing.T) {
	now := time.Now()
	device := DeviceRef{Serial: "S1"}
	capability := CapabilityReading{
		Device: device, CapturedAt: now, Metric: CapabilityMetricCounter,
		State: CapabilityStateAvailable, Source: CapabilitySourceStandardMIB,
		Reason: CapabilityReasonAvailable, DefinitionVersion: "builtin-v1",
	}
	tests := []TelemetryBatch{
		{BatchID: "counters", Kind: KindCounters, Counters: []CounterReading{
			{Device: device, CapturedAt: now}, {Device: device, CapturedAt: now.Add(time.Second)},
		}},
		{BatchID: "statuses", Kind: KindStatus, Statuses: []DeviceStatus{
			{Device: device, CapturedAt: now}, {Device: device, CapturedAt: now.Add(time.Second)},
		}},
		{BatchID: "capabilities", Kind: KindCapabilities, Capabilities: []CapabilityReading{capability, capability}},
	}
	for i := range tests {
		if err := tests[i].Validate(); err == nil {
			t.Fatalf("duplicate authoritative snapshot case %d was accepted", i)
		}
	}
}

func TestValidateCapabilityEnums(t *testing.T) {
	valid := CapabilityReading{
		Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Metric: CapabilityMetricCounter,
		State: CapabilityStateAvailable, Source: CapabilitySourceStandardMIB,
		Reason: CapabilityReasonAvailable, DefinitionVersion: "builtin-v1",
	}
	if err := (TelemetryBatch{BatchID: "valid", Kind: KindCapabilities, Capabilities: []CapabilityReading{valid}}).Validate(); err != nil {
		t.Fatalf("valid capability rejected: %v", err)
	}
	vendorErrors := valid
	vendorErrors.Metric = CapabilityMetricErrors
	vendorErrors.Source = CapabilitySourceVendorMIB
	if err := (TelemetryBatch{BatchID: "vendor-errors", Kind: KindCapabilities, Capabilities: []CapabilityReading{vendorErrors}}).Validate(); err != nil {
		t.Fatalf("valid vendor error capability rejected: %v", err)
	}
	ambiguousToner := valid
	ambiguousToner.Metric = CapabilityMetricToner
	ambiguousToner.State = CapabilityStatePartial
	ambiguousToner.Reason = CapabilityReasonTonerIdentityAmbiguous
	if err := (TelemetryBatch{BatchID: "ambiguous-toner", Kind: KindCapabilities, Capabilities: []CapabilityReading{ambiguousToner}}).Validate(); err != nil {
		t.Fatalf("valid ambiguous toner capability rejected: %v", err)
	}
	invalid := valid
	invalid.Metric = "raw_snmp_walk"
	if err := (TelemetryBatch{BatchID: "invalid", Kind: KindCapabilities, Capabilities: []CapabilityReading{invalid}}).Validate(); err == nil {
		t.Fatal("unknown capability enum was accepted")
	}
	inconsistent := valid
	inconsistent.State = CapabilityStateError
	if err := (TelemetryBatch{BatchID: "inconsistent", Kind: KindCapabilities, Capabilities: []CapabilityReading{inconsistent}}).Validate(); err == nil {
		t.Fatal("inconsistent capability state/reason was accepted")
	}
}

func TestValidateStatusAlertSources(t *testing.T) {
	valid := TelemetryBatch{
		BatchID: "status-source", Kind: KindStatus,
		Statuses: []DeviceStatus{{
			Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(),
			AlertSourcesCollected: []string{AlertSourceVendorScalar, AlertSourceIPP},
			Alerts: []StatusAlert{
				{Source: AlertSourceVendorScalar, Index: "engine-status", Description: "SC542"},
				{Source: AlertSourceIPP, Index: "media-jam-error", Description: "media-jam-error"},
			},
		}},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid status alert source rejected: %v", err)
	}

	invalid := valid
	invalid.Statuses[0].AlertSourcesCollected = []string{"raw_oid"}
	if err := invalid.Validate(); err == nil {
		t.Fatal("unknown completed alert source was accepted")
	}
}

func TestValidateStatusRejectsAmbiguousOrNonCanonicalErrorEvidence(t *testing.T) {
	validStatus := func() DeviceStatus {
		return DeviceStatus{
			Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), DeviceStatus: "stopped",
			ErrorBits: "jammed,serviceRequested", AlertSourcesCollected: []string{AlertSourceIPP},
			Alerts: []StatusAlert{{Source: AlertSourceIPP, Index: "media-jam-error", Severity: 3, Description: "media-jam-error"}},
		}
	}
	if err := (TelemetryBatch{BatchID: "valid-status", Kind: KindStatus, Statuses: []DeviceStatus{validStatus()}}).Validate(); err != nil {
		t.Fatalf("valid status evidence rejected: %v", err)
	}
	mutations := []func(*DeviceStatus){
		func(status *DeviceStatus) { status.DeviceStatus = "broken" },
		func(status *DeviceStatus) { status.ErrorBits = "serviceRequested,jammed" },
		func(status *DeviceStatus) { status.ErrorBits = "jammed,jammed" },
		func(status *DeviceStatus) { status.ErrorBits = "vendorSecretBit" },
		func(status *DeviceStatus) { status.Alerts[0].Severity = -1 },
		func(status *DeviceStatus) { status.AlertSourcesCollected = nil },
		func(status *DeviceStatus) { status.Alerts[0].Index = "" },
		func(status *DeviceStatus) { status.Alerts = append(status.Alerts, status.Alerts[0]) },
		func(status *DeviceStatus) { status.Detail = "line one\nline two" },
	}
	for i, mutate := range mutations {
		status := validStatus()
		mutate(&status)
		if err := (TelemetryBatch{BatchID: "invalid-status", Kind: KindStatus, Statuses: []DeviceStatus{status}}).Validate(); err == nil {
			t.Fatalf("invalid status evidence case %d was accepted: %+v", i, status)
		}
	}
}

func TestValidateCertifiedMonoTotalRequiresConsistentCounterEvidence(t *testing.T) {
	total, sameMono, otherMono, zeroColor, color := int64(100), int64(100), int64(90), int64(0), int64(10)
	valid := TelemetryBatch{BatchID: "certified-mono", Kind: KindCounters, Counters: []CounterReading{{
		Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total, TotalUnit: CounterUnitImpressions,
		Mono: &sameMono, Color: &zeroColor, TotalIsMono: true,
	}}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("consistent certified mono reading rejected: %v", err)
	}
	tests := []CounterReading{
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), TotalIsMono: true},
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total, Mono: &otherMono, TotalIsMono: true},
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total, Color: &color, TotalIsMono: true},
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total, HasSplit: true, TotalIsMono: true},
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total, TotalIsMono: true},
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total, TotalUnit: CounterUnitSheets, TotalIsMono: true},
	}
	for i := range tests {
		batch := TelemetryBatch{BatchID: "invalid-certified-mono", Kind: KindCounters, Counters: []CounterReading{tests[i]}}
		if err := batch.Validate(); err == nil {
			t.Fatalf("contradictory certified mono case %d was accepted", i)
		}
	}
}

func TestValidateCounterTotalUnitIsBoundedAndPairedWithTotal(t *testing.T) {
	total := int64(100)
	valid := []CounterReading{
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total},
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total, TotalUnit: CounterUnitImpressions},
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total, TotalUnit: CounterUnitSheets},
	}
	for i := range valid {
		if err := (TelemetryBatch{BatchID: "valid-unit", Kind: KindCounters, Counters: []CounterReading{valid[i]}}).Validate(); err != nil {
			t.Fatalf("valid total-unit case %d rejected: %v", i, err)
		}
	}
	invalid := []CounterReading{
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), Total: &total, TotalUnit: "pages"},
		{Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(), TotalUnit: CounterUnitImpressions},
	}
	for i := range invalid {
		if err := (TelemetryBatch{BatchID: "invalid-unit", Kind: KindCounters, Counters: []CounterReading{invalid[i]}}).Validate(); err == nil {
			t.Fatalf("invalid total-unit case %d accepted", i)
		}
	}
}

func TestValidateSuppliesRequiresOneCoherentUniqueSnapshotPerDevice(t *testing.T) {
	now := time.Now()
	base := SupplyReading{
		Device: DeviceRef{Serial: "S1", Manufacturer: "Example"}, CapturedAt: now,
		SupplyName: "Black Toner", SupplyClass: "toner", Color: "black", Status: "unknown",
	}
	valid := TelemetryBatch{BatchID: "supplies", Kind: KindSupplies, Supplies: []SupplyReading{
		base,
		{Device: base.Device, CapturedAt: now, SupplyName: "Cyan Toner", SupplyClass: "toner", Color: "cyan", Status: "unknown"},
		{Device: base.Device, CapturedAt: now, SupplyName: "Magenta Toner", SupplyClass: "toner", Color: "magenta", Status: "unknown"},
		{Device: base.Device, CapturedAt: now, SupplyName: "Yellow Toner", SupplyClass: "toner", Color: "yellow", Status: "unknown"},
	}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("coherent supply snapshot rejected: %v", err)
	}
	tests := []SupplyReading{
		{Device: base.Device, CapturedAt: now.Add(time.Second), SupplyName: "Cyan Toner", SupplyClass: "toner", Color: "cyan", Status: "unknown"},
		{Device: DeviceRef{Serial: "S1", Manufacturer: "Different"}, CapturedAt: now, SupplyName: "Cyan Toner", SupplyClass: "toner", Color: "cyan", Status: "unknown"},
		{Device: base.Device, CapturedAt: now, SupplyName: " BLACK TONER ", SupplyClass: "TONER", Color: "Black", Status: "unknown"},
	}
	for i := range tests {
		batch := TelemetryBatch{BatchID: "invalid-supplies", Kind: KindSupplies, Supplies: []SupplyReading{base, tests[i]}}
		if err := batch.Validate(); err == nil {
			t.Fatalf("incoherent supply snapshot case %d was accepted", i)
		}
	}
}

func TestValidateSuppliesRejectsPartialColorAndNonTonerSnapshots(t *testing.T) {
	now := time.Now()
	device := DeviceRef{Serial: "S1"}
	black := SupplyReading{Device: device, CapturedAt: now, SupplyName: "Black", SupplyClass: "toner", Color: "black", Status: "unknown"}
	cyan := SupplyReading{Device: device, CapturedAt: now, SupplyName: "Cyan", SupplyClass: "toner", Color: "cyan", Status: "unknown"}
	drum := SupplyReading{Device: device, CapturedAt: now, SupplyName: "Drum", SupplyClass: "drum", Color: "black", Status: "unknown"}
	for name, readings := range map[string][]SupplyReading{"partial color": {black, cyan}, "non-toner": {drum}} {
		if err := (TelemetryBatch{BatchID: name, Kind: KindSupplies, Supplies: readings}).Validate(); err == nil {
			t.Fatalf("%s snapshot was accepted", name)
		}
	}
}

func TestValidateSuppliesRejectsUnknownOrContradictoryNormalization(t *testing.T) {
	now := time.Now()
	level := int16(5)
	base := SupplyReading{
		Device: DeviceRef{Serial: "S1"}, CapturedAt: now, SupplyName: "Black Toner",
		SupplyClass: "toner", Color: "black", Status: "low", LevelPct: &level,
	}
	if err := (TelemetryBatch{BatchID: "valid-supply", Kind: KindSupplies, Supplies: []SupplyReading{base}}).Validate(); err != nil {
		t.Fatalf("valid normalized supply rejected: %v", err)
	}
	for _, mutate := range []func(*SupplyReading){
		func(reading *SupplyReading) { reading.SupplyClass = "developer" },
		func(reading *SupplyReading) { reading.Status = "nearly-empty" },
		func(reading *SupplyReading) { reading.Status = "ok" },
	} {
		invalid := base
		mutate(&invalid)
		if err := (TelemetryBatch{BatchID: "invalid-supply", Kind: KindSupplies, Supplies: []SupplyReading{invalid}}).Validate(); err == nil {
			t.Fatalf("invalid supply accepted: %+v", invalid)
		}
	}
}

func TestValidateStatusAlertLimit(t *testing.T) {
	now := time.Now()
	alerts := make([]StatusAlert, MaxStatusAlerts)
	for i := range alerts {
		alerts[i] = StatusAlert{Index: fmt.Sprintf("1.%d", i), Severity: 1}
	}
	valid := TelemetryBatch{BatchID: "status-limit", Kind: KindStatus, Statuses: []DeviceStatus{{
		Device: DeviceRef{Serial: "S1"}, CapturedAt: now, Alerts: alerts,
	}}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("%d status alerts rejected: %v", MaxStatusAlerts, err)
	}
	valid.Statuses[0].Alerts = append(valid.Statuses[0].Alerts, StatusAlert{Index: "overflow", Severity: 1})
	if err := valid.Validate(); err == nil {
		t.Fatalf("%d status alerts were accepted", MaxStatusAlerts+1)
	}
}

func TestValidateHeartbeatHealth(t *testing.T) {
	deviceCount, pending, deadLetters, storedBytes, full := 7, 12, 2, int64(4096), false
	valid := TelemetryBatch{BatchID: "heartbeat", Kind: KindHeartbeat, Health: &AgentHealth{
		DeviceCount: &deviceCount, OutboxPendingBatches: &pending, OutboxDeadLetterBatches: &deadLetters,
		OutboxStoredBytes: &storedBytes, OutboxCapacityReached: &full,
		Update: &AgentUpdateHealth{State: "candidate_staged", TargetVersion: "1.4.0", ManifestSequence: 42},
	}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid heartbeat health rejected: %v", err)
	}
	blockedByPolicy := TelemetryBatch{BatchID: "blocked-by-policy", Kind: KindHeartbeat,
		Health: &AgentHealth{Update: &AgentUpdateHealth{State: "blocked_by_policy", TargetVersion: "1.4.0", ManifestSequence: 42}}}
	if err := blockedByPolicy.Validate(); err != nil {
		t.Fatalf("blocked-by-policy heartbeat rejected: %v", err)
	}

	negative := -1
	overLimit := MaxAgentHealthCount + 1
	negativeBytes := int64(-1)
	overByteLimit := MaxAgentHealthBytes + 1
	tests := []TelemetryBatch{
		{BatchID: "negative", Kind: KindHeartbeat, Health: &AgentHealth{DeviceCount: &negative}},
		{BatchID: "large", Kind: KindHeartbeat, Health: &AgentHealth{OutboxPendingBatches: &overLimit}},
		{BatchID: "negative-bytes", Kind: KindHeartbeat, Health: &AgentHealth{OutboxStoredBytes: &negativeBytes}},
		{BatchID: "large-bytes", Kind: KindHeartbeat, Health: &AgentHealth{OutboxStoredBytes: &overByteLimit}},
		{BatchID: "bad-update-state", Kind: KindHeartbeat, Health: &AgentHealth{Update: &AgentUpdateHealth{State: "arbitrary", TargetVersion: "1.4.0", ManifestSequence: 42}}},
		{BatchID: "raw-update-error", Kind: KindHeartbeat, Health: &AgentHealth{Update: &AgentUpdateHealth{State: "failed", TargetVersion: "1.4.0", ManifestSequence: 42, FailureCode: "network timeout at secret host"}}},
		{BatchID: "failure-on-success", Kind: KindHeartbeat, Health: &AgentHealth{Update: &AgentUpdateHealth{State: "succeeded", TargetVersion: "1.4.0", ManifestSequence: 42, FailureCode: "rollback"}}},
		{BatchID: "contaminated", Kind: KindHeartbeat, Counters: []CounterReading{{Device: DeviceRef{Serial: "S1"}}}},
		{BatchID: "wrong-kind", Kind: KindCounters, Health: valid.Health, Counters: []CounterReading{{
			Device: DeviceRef{Serial: "S1"}, CapturedAt: time.Now(),
		}}},
	}
	for i := range tests {
		if err := tests[i].Validate(); err == nil {
			t.Fatalf("invalid heartbeat health case %d was accepted", i)
		}
	}
}

func TestWorkAssignmentCapabilityValidation(t *testing.T) {
	for _, test := range []struct {
		protocol     int
		ready, valid bool
	}{
		{0, false, true}, {1, false, true}, {1, true, true}, {0, true, false}, {-1, false, false}, {2, true, false},
	} {
		batch := TelemetryBatch{BatchID: "work-capability", Kind: KindHeartbeat, Health: &AgentHealth{WorkAssignmentProtocol: test.protocol, WorkAssignmentReady: test.ready}}
		if err := batch.Validate(); (err == nil) != test.valid {
			t.Fatalf("protocol=%d ready=%v: %v", test.protocol, test.ready, err)
		}
	}
}

func TestDiscoveryHealthAllowlist(t *testing.T) {
	for _, state := range []string{"", "pending", "running", "partial", "complete", "paused"} {
		if err := (&TelemetryBatch{BatchID: "health", Kind: KindHeartbeat, Health: &AgentHealth{DiscoveryState: state}}).Validate(); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
	}
	if err := (&TelemetryBatch{BatchID: "health", Kind: KindHeartbeat, Health: &AgentHealth{DiscoveryState: "secret host error"}}).Validate(); err == nil {
		t.Fatal("unallowlisted state accepted")
	}
}

func TestValidateUnidentifiedPrinters(t *testing.T) {
	seen := time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	valid := UnidentifiedPrinter{IPAddress: "192.0.2.7", Manufacturer: "Pantum", Model: "M7100DW", SysObjectID: "1.3.6.1.4.1.40093.1.1", LastSeenAt: seen}
	batch := func(protocol int, printers ...UnidentifiedPrinter) TelemetryBatch {
		return TelemetryBatch{BatchID: "b", Kind: KindHeartbeat, Health: &AgentHealth{
			UnidentifiedPrinterProtocol: protocol, UnidentifiedPrinters: printers,
		}}
	}
	if err := batch(1, valid).Validate(); err != nil {
		t.Fatalf("valid list rejected: %v", err)
	}
	if err := batch(1).Validate(); err != nil {
		t.Fatalf("empty list with the protocol rejected: %v", err)
	}
	for name, invalid := range map[string]TelemetryBatch{
		"list without protocol": batch(0, valid),
		"unknown protocol":      batch(2),
		"duplicate address":     batch(1, valid, valid),
		"hostname":              batch(1, UnidentifiedPrinter{IPAddress: "printer.local", SysObjectID: valid.SysObjectID, LastSeenAt: seen}),
		"non-enterprise oid":    batch(1, UnidentifiedPrinter{IPAddress: "192.0.2.8", SysObjectID: "1.3.6.1.2.1.1", LastSeenAt: seen}),
		"control text":          batch(1, UnidentifiedPrinter{IPAddress: "192.0.2.9", Model: "M7100\tDW", SysObjectID: valid.SysObjectID, LastSeenAt: seen}),
		"no timestamp":          batch(1, UnidentifiedPrinter{IPAddress: "192.0.2.10", SysObjectID: valid.SysObjectID}),
		"manufacturer over its limit while equal to model and firmware": batch(1, UnidentifiedPrinter{
			IPAddress: "192.0.2.11", Manufacturer: strings.Repeat("a", maxManufacturerBytes+1), Model: strings.Repeat("a", maxManufacturerBytes+1),
			Firmware: strings.Repeat("a", maxManufacturerBytes+1), SysObjectID: valid.SysObjectID, LastSeenAt: seen,
		}),
	} {
		if err := invalid.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidSysObjectID(t *testing.T) {
	for value, want := range map[string]bool{
		"": true, "1.3.6.1.4.1.40093.1.1": true, "1.3.6.1.4.1.": false, "1.3.6.1.4.1.01": false,
		"1.3.6.1.2.1.1": false, "1.3.6.1.4.1.x": false,
	} {
		if got := ValidSysObjectID(value); got != want {
			t.Errorf("ValidSysObjectID(%q) = %t, want %t", value, got, want)
		}
	}
}
