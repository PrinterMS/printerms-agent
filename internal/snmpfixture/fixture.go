package snmpfixture

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	SchemaVersion  = 1
	maxFixtureSize = 4 << 20
	maxBindings    = 16384
	maxValueBytes  = 8192
)

var (
	fixtureIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,80}$`)
	oidPattern       = regexp.MustCompile(`^\.?[0-9]+(?:\.[0-9]+)+$`)
)

type Fixture struct {
	SchemaVersion int                   `json:"schema_version"`
	ID            string                `json:"id"`
	Evidence      Evidence              `json:"evidence"`
	Device        Device                `json:"device"`
	Definition    *modeldefs.Definition `json:"definition,omitempty"`
	Scalars       []Binding             `json:"scalars"`
	Walks         []Walk                `json:"walks"`
	Expected      Expected              `json:"expected,omitempty"`
}

// ADR-0108
type Evidence struct {
	Level                string `json:"level"`
	CapturedAt           string `json:"captured_at,omitempty"`
	SanitizationReviewed bool   `json:"sanitization_reviewed,omitempty"`
	CounterReference     string `json:"counter_reference,omitempty"`
	CounterReferenceID   string `json:"counter_reference_id,omitempty"`
	TonerReference       string `json:"toner_reference,omitempty"`
	TonerReferenceID     string `json:"toner_reference_id,omitempty"`
	ErrorReference       string `json:"error_reference,omitempty"`
	ErrorReferenceID     string `json:"error_reference_id,omitempty"`
	Notes                string `json:"notes,omitempty"`
}

type Device struct {
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Firmware     string `json:"firmware"`
	Serial       string `json:"serial"`
}

type Binding struct {
	OID      string  `json:"oid"`
	Type     string  `json:"type"`
	Integer  *int64  `json:"integer,omitempty"`
	String   *string `json:"string,omitempty"`
	BytesHex *string `json:"bytes_hex,omitempty"`
}

type Walk struct {
	Root     string    `json:"root"`
	Bindings []Binding `json:"bindings"`
}

type Expected struct {
	Identity *ExpectedIdentity `json:"identity,omitempty"`
	Counter  *ExpectedCounter  `json:"counter,omitempty"`
	Toner    *ExpectedToner    `json:"toner,omitempty"`
	Errors   *ExpectedErrors   `json:"errors,omitempty"`
}

type ExpectedIdentity struct {
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Serial       string `json:"serial"`
}

type ExpectedCounter struct {
	Total *int64 `json:"total"`
	Mono  *int64 `json:"mono,omitempty"`
	Color *int64 `json:"color,omitempty"`
	Scan  *int64 `json:"scan,omitempty"`
}

type ExpectedToner struct {
	Supplies []ExpectedSupply `json:"supplies"`
}

type ExpectedSupply struct {
	Description string `json:"description"`
	Color       string `json:"color,omitempty"`
	Pct         *int16 `json:"pct"`
	Status      string `json:"status"`
}

type ExpectedErrors struct {
	Phase         string                `json:"phase"`
	PrinterStatus string                `json:"printer_status"`
	ErrorBits     []string              `json:"error_bits"`
	Alerts        []ExpectedAlert       `json:"alerts"`
	VendorFaults  []ExpectedVendorFault `json:"vendor_faults,omitempty"`
	ConsoleText   string                `json:"console_text"`
}

type ExpectedAlert struct {
	Index       string `json:"index"`
	Severity    int32  `json:"severity"`
	Training    int32  `json:"training"`
	Group       int32  `json:"group"`
	Code        int32  `json:"code"`
	Description string `json:"description"`
}

type ExpectedVendorFault struct {
	Key         string `json:"key"`
	Description string `json:"description"`
}

func Load(path string) (Fixture, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // caller-selected local certification fixture
	if err != nil {
		return Fixture{}, fmt.Errorf("read fixture: %w", err)
	}
	return Decode(raw)
}

func Decode(raw []byte) (Fixture, error) {
	var fixture Fixture
	if err := strictjson.Decode(raw, &fixture, maxFixtureSize, 32); err != nil {
		return Fixture{}, fmt.Errorf("decode fixture: %w", err)
	}
	if err := fixture.Validate(); err != nil {
		return Fixture{}, err
	}
	return fixture, nil
}

// ADR-0108
func (f Fixture) Validate() error {
	if f.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version = %d, want %d", f.SchemaVersion, SchemaVersion)
	}
	if !fixtureIDPattern.MatchString(f.ID) {
		return errors.New("id must be 3-81 lowercase letters, digits, dots, underscores, or hyphens")
	}
	if strings.TrimSpace(f.Device.Manufacturer) == "" || strings.TrimSpace(f.Device.Model) == "" || strings.TrimSpace(f.Device.Firmware) == "" {
		return errors.New("device manufacturer, model, and firmware are required")
	}
	if !strings.HasPrefix(f.Device.Serial, "SANITIZED-") || len(f.Device.Serial) > 96 {
		return errors.New("device serial must use a SANITIZED- placeholder")
	}
	if len(f.Evidence.Notes) > 1000 {
		return errors.New("evidence notes exceed 1000 bytes")
	}
	if err := f.validateEvidence(); err != nil {
		return err
	}
	if len(f.Scalars) > maxBindings {
		return errors.New("too many scalar bindings")
	}
	seenScalars := make(map[string]struct{}, len(f.Scalars))
	for i, binding := range f.Scalars {
		if err := validateBinding(binding); err != nil {
			return fmt.Errorf("scalars[%d]: %w", i, err)
		}
		key := normalizeOID(binding.OID)
		if _, exists := seenScalars[key]; exists {
			return fmt.Errorf("duplicate scalar OID %s", binding.OID)
		}
		seenScalars[key] = struct{}{}
	}
	seenRoots := make(map[string]struct{}, len(f.Walks))
	totalBindings := len(f.Scalars)
	for i, walk := range f.Walks {
		if !oidPattern.MatchString(walk.Root) {
			return fmt.Errorf("walks[%d]: invalid root OID", i)
		}
		root := normalizeOID(walk.Root)
		if _, exists := seenRoots[root]; exists {
			return fmt.Errorf("duplicate walk root %s", walk.Root)
		}
		seenRoots[root] = struct{}{}
		seen := make(map[string]struct{}, len(walk.Bindings))
		for j, binding := range walk.Bindings {
			if err := validateBinding(binding); err != nil {
				return fmt.Errorf("walks[%d].bindings[%d]: %w", i, j, err)
			}
			oid := normalizeOID(binding.OID)
			if oid != root && !strings.HasPrefix(oid, root+".") {
				return fmt.Errorf("walks[%d].bindings[%d]: OID is outside root", i, j)
			}
			if _, exists := seen[oid]; exists {
				return fmt.Errorf("walks[%d]: duplicate binding OID %s", i, binding.OID)
			}
			seen[oid] = struct{}{}
		}
		totalBindings += len(walk.Bindings)
	}
	if totalBindings > maxBindings {
		return errors.New("too many total bindings")
	}
	if f.Definition != nil {
		_, matched, err := modeldefs.ResolveDefinition(*f.Definition, f.modelIdentity())
		if err != nil {
			return fmt.Errorf("definition: %w", err)
		}
		if !matched {
			return errors.New("definition does not match the fixture device identity")
		}
	}
	if f.Expected.Identity != nil {
		identity := f.Expected.Identity
		if identity.Manufacturer != f.Device.Manufacturer || identity.Model != f.Device.Model || identity.Serial != f.Device.Serial {
			return errors.New("expected identity must exactly match sanitized device metadata")
		}
	}
	return f.validateExpectations()
}

func (f Fixture) modelIdentity() modeldefs.Identity {
	return modeldefs.Identity{
		Manufacturer: f.Device.Manufacturer, Model: f.Device.Model, Firmware: f.Device.Firmware,
		SysObjectID: f.scalarString(snmp.OIDSysObjectID), SysDescr: f.scalarString(snmp.OIDSysDescr),
	}
}

func (f Fixture) scalarString(oid string) string {
	wanted := normalizeOID(oid)
	for _, binding := range f.Scalars {
		if normalizeOID(binding.OID) == wanted && binding.String != nil {
			return *binding.String
		}
	}
	return ""
}

func (f Fixture) validateEvidence() error {
	switch f.Evidence.Level {
	case "synthetic":
		if f.Evidence.CapturedAt != "" {
			return errors.New("synthetic evidence cannot have captured_at")
		}
	case "field", "captured", "certified":
		if _, err := time.Parse(time.RFC3339, f.Evidence.CapturedAt); err != nil {
			return errors.New("field, captured and certified evidence require RFC3339 captured_at")
		}
	default:
		return errors.New("evidence level must be synthetic, field, captured, or certified")
	}
	if f.Evidence.Level != "certified" {
		return nil
	}
	if !f.Evidence.SanitizationReviewed {
		return errors.New("certified evidence requires sanitization_reviewed=true")
	}
	if f.Expected.Counter != nil && !oneOf(f.Evidence.CounterReference, "panel", "configuration_page", "service_report") {
		return errors.New("certified counter expectation requires panel, configuration_page, or service_report reference")
	}
	if f.Expected.Counter != nil && strings.TrimSpace(f.Evidence.CounterReferenceID) == "" {
		return errors.New("certified counter expectation requires counter_reference_id")
	}
	if f.Expected.Toner != nil && !oneOf(f.Evidence.TonerReference, "panel", "supplies_page") {
		return errors.New("certified toner expectation requires panel or supplies_page reference")
	}
	if f.Expected.Toner != nil && strings.TrimSpace(f.Evidence.TonerReferenceID) == "" {
		return errors.New("certified toner expectation requires toner_reference_id")
	}
	if f.Expected.Errors != nil && !oneOf(f.Evidence.ErrorReference, "observed_fault", "injected_fault", "cleared_fault") {
		return errors.New("certified error expectation requires observed_fault, injected_fault, or cleared_fault reference")
	}
	if f.Expected.Errors != nil && strings.TrimSpace(f.Evidence.ErrorReferenceID) == "" {
		return errors.New("certified error expectation requires error_reference_id")
	}
	if f.Expected.Counter == nil && f.Expected.Toner == nil && f.Expected.Errors == nil {
		return errors.New("certified fixture must contain at least one signal expectation")
	}
	return nil
}

func (f Fixture) validateExpectations() error {
	if counter := f.Expected.Counter; counter != nil {
		if counter.Total == nil || *counter.Total < 0 {
			return errors.New("expected counter requires a nonnegative total")
		}
		for _, field := range []struct {
			name  string
			value *int64
		}{{"mono", counter.Mono}, {"color", counter.Color}, {"scan", counter.Scan}} {
			if field.value != nil && *field.value < 0 {
				return fmt.Errorf("expected counter %s cannot be negative", field.name)
			}
		}
	}
	if toner := f.Expected.Toner; toner != nil {
		if len(toner.Supplies) == 0 {
			return errors.New("expected toner requires at least one supply")
		}
		seen := make(map[string]struct{}, len(toner.Supplies))
		for i, supply := range toner.Supplies {
			if strings.TrimSpace(supply.Description) == "" {
				return fmt.Errorf("expected toner supplies[%d] requires description", i)
			}
			if supply.Pct != nil && (*supply.Pct < 0 || *supply.Pct > 100) {
				return fmt.Errorf("expected toner supplies[%d] pct must be 0-100 or null", i)
			}
			if !oneOf(supply.Status, "ok", "low", "out", "some", "unknown") {
				return fmt.Errorf("expected toner supplies[%d] has invalid status", i)
			}
			key := strings.ToLower(strings.TrimSpace(supply.Color)) + "\x00" + strings.ToLower(strings.TrimSpace(supply.Description))
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate expected toner supply %q", supply.Description)
			}
			seen[key] = struct{}{}
		}
	}
	if expectedErrors := f.Expected.Errors; expectedErrors != nil {
		vendorKeys := make(map[string]struct{}, len(expectedErrors.VendorFaults))
		for i, fault := range expectedErrors.VendorFaults {
			key := strings.TrimSpace(fault.Key)
			if key == "" {
				return fmt.Errorf("expected vendor fault[%d] requires key", i)
			}
			if strings.TrimSpace(fault.Description) == "" {
				return fmt.Errorf("expected vendor fault[%d] requires description", i)
			}
			if _, exists := vendorKeys[key]; exists {
				return fmt.Errorf("duplicate expected vendor fault key %q", key)
			}
			vendorKeys[key] = struct{}{}
		}
		hasCodeEvidence := strings.TrimSpace(expectedErrors.ConsoleText) != "" || len(expectedErrors.VendorFaults) > 0 ||
			slices.ContainsFunc(expectedErrors.Alerts, func(alert ExpectedAlert) bool {
				return alert.Code != 0 || strings.TrimSpace(alert.Description) != ""
			})
		switch expectedErrors.Phase {
		case "active":
			if !hasCodeEvidence {
				return errors.New("active expected errors requires an alert code/description or console text")
			}
			if f.Evidence.Level == "certified" && !oneOf(f.Evidence.ErrorReference, "observed_fault", "injected_fault") {
				return errors.New("active certified error evidence requires observed_fault or injected_fault reference")
			}
		case "cleared":
			if hasCodeEvidence || len(expectedErrors.ErrorBits) != 0 || len(expectedErrors.Alerts) != 0 || len(expectedErrors.VendorFaults) != 0 {
				return errors.New("cleared expected errors must have no error bits, alerts, vendor faults, or console text")
			}
			if f.Evidence.Level == "certified" && f.Evidence.ErrorReference != "cleared_fault" {
				return errors.New("cleared certified error evidence requires cleared_fault reference")
			}
		default:
			return errors.New("expected errors phase must be active or cleared")
		}
	}
	for _, reference := range []struct{ name, id string }{
		{"counter_reference_id", f.Evidence.CounterReferenceID},
		{"toner_reference_id", f.Evidence.TonerReferenceID},
		{"error_reference_id", f.Evidence.ErrorReferenceID},
	} {
		if len(reference.id) > 200 {
			return fmt.Errorf("%s exceeds 200 bytes", reference.name)
		}
	}
	return nil
}

func validateBinding(binding Binding) error {
	if !oidPattern.MatchString(binding.OID) {
		return errors.New("invalid OID")
	}
	values := 0
	if binding.Integer != nil {
		values++
	}
	if binding.String != nil {
		values++
	}
	if binding.BytesHex != nil {
		values++
	}
	if values != 1 {
		return errors.New("exactly one typed value is required")
	}
	switch binding.Type {
	case "integer":
		if binding.Integer == nil {
			return errors.New("integer type requires integer")
		}
	case "string":
		if binding.String == nil {
			return errors.New("string type requires string")
		}
		if len(*binding.String) > maxValueBytes {
			return errors.New("string exceeds size limit")
		}
	case "oid":
		if binding.String == nil {
			return errors.New("oid type requires string")
		}
		if _, ok := OIDValue(*binding.String); !ok {
			return errors.New("oid type requires a dotted OID value that is not IPv4-shaped")
		}
	case "bytes_hex":
		if binding.BytesHex == nil {
			return errors.New("bytes_hex type requires bytes_hex")
		}
		if len(*binding.BytesHex) > maxValueBytes*2 {
			return errors.New("bytes_hex exceeds size limit")
		}
		if _, err := hex.DecodeString(*binding.BytesHex); err != nil {
			return errors.New("bytes_hex is not valid hexadecimal")
		}
	default:
		return errors.New("type must be integer, string, or bytes_hex")
	}
	return nil
}

func oneOf(value string, allowed ...string) bool {
	return slices.Contains(allowed, value)
}

func normalizeOID(oid string) string { return strings.TrimPrefix(oid, ".") }

// ADR-0108
func OIDValue(text string) (string, bool) {
	value := normalizeOID(strings.TrimRight(text, "\x00"))
	if len(value) > maxValueBytes || !oidPattern.MatchString(value) || strings.Count(value, ".") == 3 {
		return "", false
	}
	return value, true
}

func bindingFromPDU(pdu snmp.PDU) Binding {
	oid := normalizeOID(pdu.OID)
	if pdu.IsInt {
		value := pdu.Int
		return Binding{OID: oid, Type: "integer", Integer: &value}
	}
	if pdu.IsOID {
		if value, ok := OIDValue(string(pdu.Bytes)); ok {
			return Binding{OID: oid, Type: "oid", String: &value}
		}
	}
	if oid == snmp.OIDHrPrinterDetectedErrorState {
		value := hex.EncodeToString(pdu.Bytes)
		return Binding{OID: oid, Type: "bytes_hex", BytesHex: &value}
	}
	if isPrintableText(pdu.Bytes) {
		value := string(pdu.Bytes)
		return Binding{OID: oid, Type: "string", String: &value}
	}
	value := hex.EncodeToString(pdu.Bytes)
	return Binding{OID: oid, Type: "bytes_hex", BytesHex: &value}
}

func (binding Binding) pdu() (snmp.PDU, error) {
	oid := normalizeOID(binding.OID)
	switch binding.Type {
	case "integer":
		return snmp.IntPDU(oid, *binding.Integer), nil
	case "string":
		return snmp.StrPDU(oid, *binding.String), nil
	case "oid":
		return snmp.OIDPDU(oid, *binding.String), nil
	case "bytes_hex":
		value, err := hex.DecodeString(*binding.BytesHex)
		if err != nil {
			return snmp.PDU{}, err
		}
		return snmp.BytesPDU(oid, value), nil
	default:
		return snmp.PDU{}, fmt.Errorf("unsupported binding type %q", binding.Type)
	}
}

func isPrintableText(value []byte) bool {
	if !utf8.Valid(value) {
		return false
	}
	for _, b := range value {
		if b == 0 || b == '\t' || b == '\n' || b == '\r' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

func sortBindings(bindings []Binding) {
	sort.Slice(bindings, func(i, j int) bool { return normalizeOID(bindings[i].OID) < normalizeOID(bindings[j].OID) })
}
