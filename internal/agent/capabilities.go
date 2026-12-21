package agent

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/meterstate"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/tonerset"
)

const (
	builtinCapabilityDefinitionVersion = "builtin-v1"
	ippCapabilityDefinitionVersion     = "ipp-v2.2"
	capabilityResendInterval           = 24 * time.Hour
)

type capabilityObservation struct {
	device      *device
	reading     proto.CapabilityReading
	fingerprint string
}

func counterCapability(
	d *device,
	baseline snmp.Counters,
	baselineErr error,
	vendor snmp.VendorCounters,
	hasVendorPack bool,
	selectedTotal *int64,
	selectedUnit string,
	certifiedMonochromeTotal bool,
	capturedAt time.Time,
) proto.CapabilityReading {
	vendorUsed := hasVendorPack && (vendor.Total != nil || vendor.HasSplit())
	source := proto.CapabilitySourceNone
	switch {
	case baseline.Total != nil && vendorUsed:
		source = proto.CapabilitySourceStandardAndVendor
	case baseline.Total != nil:
		source = proto.CapabilitySourceStandardMIB
	case vendorUsed:
		source = proto.CapabilitySourceVendorMIB
	}

	state, reason := proto.CapabilityStateUnavailable, proto.CapabilityReasonNoUsableValue
	// ADR-0065
	switch {
	case vendor.SplitWithheld && (!certifiedMonochromeTotal || selectedTotal == nil):
		source = proto.CapabilitySourceNone
	case (certifiedMonochromeTotal && (selectedTotal != nil || vendor.Mono != nil)) ||
		(vendor.Mono != nil && vendor.Color != nil) ||
		(selectedTotal != nil && selectedUnit == proto.CounterUnitImpressions):
		state, reason = proto.CapabilityStateAvailable, proto.CapabilityReasonAvailable
	case selectedTotal != nil && selectedUnit == proto.CounterUnitSheets:
		state, reason = proto.CapabilityStatePartial, proto.CapabilityReasonCounterUnitSheets
	case selectedTotal != nil:
		state, reason = proto.CapabilityStatePartial, proto.CapabilityReasonCounterUnitUnknown
	case vendor.HasSplit():
		state, reason = proto.CapabilityStatePartial, proto.CapabilityReasonSplitOnly
	case baselineErr != nil:
		state, reason = proto.CapabilityStateError, proto.CapabilityReasonCollectionError
	}
	return newCapabilityReading(d, proto.CapabilityMetricCounter, state, source, reason, capturedAt)
}

// ADR-0065
type counterTotalSelection struct {
	total    *int64
	unit     string
	wrapBits uint8
	source   string
}

// ADR-0065
func selectCounterTotal(
	baseline snmp.Counters,
	vendor snmp.VendorCounters,
	hasVendorPack bool,
	totalIsMono bool,
) counterTotalSelection {
	total, unit, wrapBits := baseline.Total, baseline.TotalUnit, baseline.TotalWrapBits
	source := meterstate.TotalStandard
	if total == nil && hasVendorPack && vendor.Total != nil {
		total = vendor.Total
		wrapBits = 0
		source = meterstate.TotalVendor
	}
	if total != nil && *total == 0 && hasVendorPack && vendor.TotalIsMarkerLife {
		total, wrapBits = vendor.Total, 0
		if total == nil {
			unit = ""
		}
	}
	if total != nil && unit == "" && totalIsMono && (!hasVendorPack || !vendor.SplitReported()) {
		unit = proto.CounterUnitImpressions
	}
	if total == nil {
		source = ""
	}
	return counterTotalSelection{total: total, unit: unit, wrapBits: wrapBits, source: source}
}

func counterIPPCapability(d *device, snapshot printeripp.Snapshot, capturedAt time.Time) proto.CapabilityReading {
	state, reason := proto.CapabilityStateUnavailable, proto.CapabilityReasonNoUsableValue
	if snapshot.Counter != nil {
		state, reason = proto.CapabilityStateAvailable, proto.CapabilityReasonAvailable
	}
	reading := newCapabilityReading(d, proto.CapabilityMetricCounter, state, proto.CapabilitySourceIPP, reason, capturedAt)
	reading.DefinitionVersion = ippCapabilityDefinitionVersion
	return reading
}

func tonerCapability(
	d *device,
	supplies []snmp.Supply,
	source snmp.SupplyCollectionSource,
	collectionErr error,
	capturedAt time.Time,
) proto.CapabilityReading {
	capabilitySource := proto.CapabilitySourceStandardMIB
	switch source {
	case snmp.SupplySourceVendor:
		capabilitySource = proto.CapabilitySourceVendorMIB
	case snmp.SupplySourceStandardFallback:
		capabilitySource = proto.CapabilitySourceStandardFallback
	}
	if errors.Is(collectionErr, snmp.ErrTonerColorContradiction) {
		return newCapabilityReading(d, proto.CapabilityMetricToner, proto.CapabilityStatePartial,
			capabilitySource, proto.CapabilityReasonTonerIdentityAmbiguous, capturedAt)
	}
	if collectionErr != nil {
		return newCapabilityReading(d, proto.CapabilityMetricToner, proto.CapabilityStateError,
			capabilitySource, proto.CapabilityReasonCollectionError, capturedAt)
	}
	var toners tonerLevels
	for i := range supplies {
		supply := &supplies[i]
		toners.add(supply.Class, supply.Color, supply.Description, supply.Pct != nil, supply.Status)
	}
	state, reason := toners.state()
	return newCapabilityReading(d, proto.CapabilityMetricToner, state, capabilitySource, reason, capturedAt)
}

func tonerIPPCapability(d *device, snapshot printeripp.Snapshot, capturedAt time.Time) proto.CapabilityReading {
	var toners tonerLevels
	for i := range snapshot.Supplies {
		supply := &snapshot.Supplies[i]
		toners.add(supply.Class, supply.Color, supply.Name, supply.Pct != nil, supply.Status)
	}
	state, reason := toners.state()
	reading := newCapabilityReading(d, proto.CapabilityMetricToner, state, proto.CapabilitySourceIPP, reason, capturedAt)
	reading.DefinitionVersion = ippCapabilityDefinitionVersion
	return reading
}

type tonerLevels struct {
	identities  []tonerIdentity
	percentage  bool
	qualitative bool
}

func (t *tonerLevels) add(class, color, name string, hasPercentage bool, status string) {
	if class != "toner" {
		return
	}
	t.identities = append(t.identities, tonerIdentity{class: class, color: color, name: name})
	t.percentage = t.percentage || hasPercentage
	t.qualitative = t.qualitative || (status != "" && status != "unknown")
}

func (t tonerLevels) state() (state, reason string) {
	switch {
	case len(t.identities) > 0 && !completeCanonicalTonerIdentity(t.identities):
		return proto.CapabilityStatePartial, proto.CapabilityReasonTonerIdentityAmbiguous
	case t.percentage:
		return proto.CapabilityStateAvailable, proto.CapabilityReasonAvailable
	case t.qualitative:
		return proto.CapabilityStatePartial, proto.CapabilityReasonQualitativeOnly
	}
	return proto.CapabilityStateUnavailable, proto.CapabilityReasonNoUsableValue
}

type tonerIdentity struct {
	class string
	color string
	name  string
}

func completeCanonicalTonerIdentity(identities []tonerIdentity) bool {
	var colors tonerset.Set
	physicalIdentities := map[string]struct{}{}
	for i := range identities {
		if identities[i].class != "toner" {
			continue
		}
		color := tonerset.Canonical(identities[i].color)
		if color == "" {
			return false
		}
		identity := strings.ToLower(strings.TrimSpace(identities[i].class)) + "\x00" + color + "\x00" +
			strings.ToLower(strings.TrimSpace(identities[i].name))
		if _, duplicate := physicalIdentities[identity]; duplicate {
			return false
		}
		physicalIdentities[identity] = struct{}{}
		colors.Add(color)
	}
	return colors.BlackOnly() || colors.KCMY()
}

func errorCapability(d *device, status snmp.Status, collectionErr error, capturedAt time.Time) proto.CapabilityReading {
	if collectionErr != nil {
		return newCapabilityReading(d, proto.CapabilityMetricErrors, proto.CapabilityStateError,
			proto.CapabilitySourceNone, proto.CapabilityReasonCollectionError, capturedAt)
	}
	standardCodeChannel := status.AlertsAvailable || status.ConsoleAvailable
	vendorCodeChannel := status.VendorErrorsAvailable
	codeChannel := standardCodeChannel || vendorCodeChannel
	bitChannel := status.DetectedErrorStateAvailable
	codeObserved := status.ConsoleText != ""
	for i := range status.Alerts {
		codeObserved = codeObserved || status.Alerts[i].Code != 0 || status.Alerts[i].Description != ""
	}
	sourceCount := 0
	for _, available := range []bool{standardCodeChannel, vendorCodeChannel, bitChannel} {
		if available {
			sourceCount++
		}
	}
	source := proto.CapabilitySourceNone
	switch {
	case sourceCount > 1:
		source = proto.CapabilitySourceCombined
	case standardCodeChannel:
		source = proto.CapabilitySourcePrinterMIB
	case vendorCodeChannel:
		source = proto.CapabilitySourceVendorMIB
	case bitChannel:
		source = proto.CapabilitySourceHostResources
	}
	if status.AlertsAvailable && !status.AlertsOK {
		return newCapabilityReading(d, proto.CapabilityMetricErrors, proto.CapabilityStatePartial,
			source, proto.CapabilityReasonAlertTableTruncated, capturedAt)
	}
	if codeObserved {
		return newCapabilityReading(d, proto.CapabilityMetricErrors, proto.CapabilityStateAvailable,
			source, proto.CapabilityReasonAvailable, capturedAt)
	}
	if codeChannel {
		return newCapabilityReading(d, proto.CapabilityMetricErrors, proto.CapabilityStatePartial,
			source, proto.CapabilityReasonCodeNotObserved, capturedAt)
	}
	if bitChannel {
		return newCapabilityReading(d, proto.CapabilityMetricErrors, proto.CapabilityStatePartial,
			source, proto.CapabilityReasonAlertTableUnavailable, capturedAt)
	}
	return newCapabilityReading(d, proto.CapabilityMetricErrors, proto.CapabilityStateUnavailable,
		proto.CapabilitySourceNone, proto.CapabilityReasonNoUsableValue, capturedAt)
}

func errorCapabilityWithIPP(
	d *device,
	status snmp.Status,
	snmpErr error,
	snmpIdentityProven bool,
	snapshot printeripp.Snapshot,
	capturedAt time.Time,
) proto.CapabilityReading {
	snmpAvailable := snmpIdentityProven && snmpErr == nil
	standardCodeChannel := snmpAvailable && (status.AlertsAvailable || status.ConsoleAvailable)
	vendorCodeChannel := snmpAvailable && status.VendorErrorsAvailable
	bitChannel := snmpAvailable && status.DetectedErrorStateAvailable
	ippCodeChannel := snapshot.ReasonsComplete
	codeObserved := len(snapshot.Reasons) > 0
	if snmpAvailable {
		codeObserved = codeObserved || status.ConsoleText != ""
		for i := range status.Alerts {
			codeObserved = codeObserved || status.Alerts[i].Code != 0 || status.Alerts[i].Description != ""
		}
	}
	sourceCount := 0
	for _, available := range []bool{standardCodeChannel, vendorCodeChannel, bitChannel, ippCodeChannel} {
		if available {
			sourceCount++
		}
	}
	source := proto.CapabilitySourceIPP
	switch {
	case sourceCount > 1:
		source = proto.CapabilitySourceCombined
	case ippCodeChannel:
		source = proto.CapabilitySourceIPP
	case standardCodeChannel:
		source = proto.CapabilitySourcePrinterMIB
	case vendorCodeChannel:
		source = proto.CapabilitySourceVendorMIB
	case bitChannel:
		source = proto.CapabilitySourceHostResources
	}
	state, reason := proto.CapabilityStateUnavailable, proto.CapabilityReasonNoUsableValue
	switch {
	case snmpAvailable && status.AlertsAvailable && !status.AlertsOK && !ippCodeChannel:
		state, reason = proto.CapabilityStatePartial, proto.CapabilityReasonAlertTableTruncated
	case codeObserved:
		state, reason = proto.CapabilityStateAvailable, proto.CapabilityReasonAvailable
	case standardCodeChannel || vendorCodeChannel || ippCodeChannel:
		state, reason = proto.CapabilityStatePartial, proto.CapabilityReasonCodeNotObserved
	case bitChannel:
		state, reason = proto.CapabilityStatePartial, proto.CapabilityReasonAlertTableUnavailable
	}
	reading := newCapabilityReading(d, proto.CapabilityMetricErrors, state, source, reason, capturedAt)
	reading.DefinitionVersion = ippCapabilityDefinitionVersion
	return reading
}

func newCapabilityReading(d *device, metric, state, source, reason string, capturedAt time.Time) proto.CapabilityReading {
	return proto.CapabilityReading{
		Device: d.ref(), CapturedAt: capturedAt, Metric: metric, State: state, Source: source,
		Reason: reason, DefinitionVersion: builtinCapabilityDefinitionVersion,
	}
}

func pendingCapabilityLocked(d *device, reading proto.CapabilityReading) (capabilityObservation, bool) {
	fingerprint := capabilityFingerprint(reading)
	if d.lastCapabilityFP != nil && d.lastCapabilityFP[reading.Metric] == fingerprint &&
		time.Since(d.lastCapabilitySent[reading.Metric]) < capabilityResendInterval {
		return capabilityObservation{}, false
	}
	return capabilityObservation{device: d, reading: reading, fingerprint: fingerprint}, true
}

func capabilityFingerprint(reading proto.CapabilityReading) string {
	reading.CapturedAt = time.Time{}
	payload, err := json.Marshal(reading)
	if err != nil {
		return ""
	}
	return string(payload)
}

func (a *Agent) enqueueCapabilities(observations []capabilityObservation) {
	for part := range slices.Chunk(observations, proto.MaxBatchDevices) {
		readings := make([]proto.CapabilityReading, 0, len(part))
		for i := range part {
			readings = append(readings, part[i].reading)
		}
		if !a.enqueue(proto.TelemetryBatch{
			Kind: proto.KindCapabilities, BatchID: a.newBatchID(), CapturedAt: time.Now().UTC(),
			Capabilities: readings,
		}) {
			continue
		}
		sentAt := time.Now()
		for i := range part {
			metric, fingerprint := part[i].reading.Metric, part[i].fingerprint
			part[i].device.update(func(d *device) {
				if d.lastCapabilityFP == nil {
					d.lastCapabilityFP = map[string]string{}
				}
				if d.lastCapabilitySent == nil {
					d.lastCapabilitySent = map[string]time.Time{}
				}
				d.lastCapabilityFP[metric] = fingerprint
				d.lastCapabilitySent[metric] = sentAt
			})
		}
	}
}
