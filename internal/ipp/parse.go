package ipp

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/OpenPrinting/goipp"

	"github.com/PrinterMS/printerms-agent/internal/normalize"
	"github.com/PrinterMS/printerms-agent/internal/tonerset"
)

const (
	maxAttributes = 256
	maxValues     = 128
	maxSupplies   = 64
	maxReasons    = 64
)

var (
	keywordPattern         = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	supplyKeyPattern       = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	supplyAlphaPattern     = regexp.MustCompile(`^[A-Za-z]+$`)
	supplyExtensionPattern = regexp.MustCompile(`^[A-Za-z0-9.,-]+$`)
	supplyIntegerPattern   = regexp.MustCompile(`^-?[0-9]+$`)
)

type Snapshot struct {
	Serial          string
	Manufacturer    string
	Model           string
	Firmware        string
	Counter         *int64
	ColorSupported  *bool
	Supplies        []Supply
	State           string
	Reasons         []Reason
	ReasonsComplete bool
}

type Supply struct {
	Name        string
	Class       string
	Color       string
	Pct         *int16
	Status      string
	LevelRaw    *int64
	MaxCapacity *int64
	Unit        string
	sourceIndex string
}

type Reason struct {
	Keyword  string
	Severity int32
}

func parseIdentitySnapshot(attributes goipp.Attributes, expectedSerial string) (Snapshot, error) {
	_, snapshot, err := identifiedAttributes(attributes, expectedSerial)
	return snapshot, err
}

func parseCounterSnapshot(attributes goipp.Attributes, expectedSerial string) (Snapshot, error) {
	byName, snapshot, err := identifiedAttributes(attributes, expectedSerial)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.Counter, err = parseCounter(byName["printer-impressions-completed"])
	return snapshot, err
}

func parseSupplySnapshot(attributes goipp.Attributes, expectedSerial string) (Snapshot, error) {
	byName, snapshot, err := identifiedAttributes(attributes, expectedSerial)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.ColorSupported, err = parseColorSupported(byName["color-supported"])
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.Supplies, err = parseSupplies(byName["printer-supply"], snapshot.ColorSupported)
	return snapshot, err
}

// ADR-0102
func parseStatusSnapshot(attributes goipp.Attributes, expectedSerial string) (Snapshot, error) {
	byName, snapshot, err := identifiedAttributes(attributes, expectedSerial)
	if err != nil {
		return Snapshot{}, err
	}
	if state, stateErr := parseState(byName["printer-state"]); stateErr == nil {
		snapshot.State = state
	}
	if reasons, complete, reasonsErr := parseReasons(byName["printer-state-reasons"], snapshot.State); reasonsErr == nil {
		snapshot.Reasons = reasons
		snapshot.ReasonsComplete = complete
	}
	return snapshot, nil
}

func identifiedAttributes(attributes goipp.Attributes, expectedSerial string) (map[string]goipp.Attribute, Snapshot, error) {
	byName, err := indexAttributes(attributes)
	if err != nil {
		return nil, Snapshot{}, err
	}
	snapshot, err := parseIdentity(byName, expectedSerial)
	return byName, snapshot, err
}

func indexAttributes(attributes goipp.Attributes) (map[string]goipp.Attribute, error) {
	if len(attributes) > maxAttributes {
		return nil, fmt.Errorf("IPP printer group exceeds %d attributes", maxAttributes)
	}
	byName := make(map[string]goipp.Attribute, len(attributes))
	for _, attribute := range attributes {
		if len(attribute.Values) > maxValues {
			return nil, fmt.Errorf("IPP attribute %q exceeds %d values", attribute.Name, maxValues)
		}
		name := strings.ToLower(attribute.Name)
		if _, exists := byName[name]; exists {
			return nil, fmt.Errorf("duplicate IPP attribute %q", name)
		}
		byName[name] = attribute
	}
	return byName, nil
}

func parseIdentity(byName map[string]goipp.Attribute, expectedSerial string) (Snapshot, error) {
	directSerial, err := optionalSingleText(byName["printer-serial-number"], goipp.TagText, 255)
	if err != nil {
		return Snapshot{}, fmt.Errorf("printer-serial-number: %w", err)
	}
	deviceID, err := optionalSingleText(byName["printer-device-id"], goipp.TagText, 1023)
	if err != nil {
		return Snapshot{}, fmt.Errorf("printer-device-id: %w", err)
	}
	deviceIdentity, err := parseDeviceID(deviceID)
	if err != nil {
		return Snapshot{}, err
	}
	serial, err := reconcileSerials(directSerial, deviceIdentity.Serial)
	if err != nil {
		return Snapshot{}, err
	}
	if serial == "" {
		return Snapshot{}, errors.New("IPP response did not prove a printer serial")
	}
	if expectedSerial != "" && serial != expectedSerial {
		return Snapshot{}, fmt.Errorf("IPP serial mismatch: expected %q, got %q", expectedSerial, serial)
	}
	makeAndModel, err := optionalSingleText(byName["printer-make-and-model"], goipp.TagText, 127)
	if err != nil {
		return Snapshot{}, fmt.Errorf("printer-make-and-model: %w", err)
	}

	snapshot := Snapshot{
		Serial: serial, Manufacturer: deviceIdentity.Manufacturer,
		Model:    cmp.Or(deviceIdentity.Model, makeAndModel),
		Firmware: firmwareVersion(byName["printer-firmware-string-version"]),
	}
	return snapshot, nil
}

// ADR-0102
func firmwareVersion(attribute goipp.Attribute) string {
	if len(attribute.Values) == 0 {
		return ""
	}
	first := attribute.Values[0]
	if first.T != goipp.TagText && first.T != goipp.TagName {
		return ""
	}
	value, err := textValue(first.V)
	value = strings.TrimSpace(value)
	if err != nil || value == "" || len(value) > 256 || !utf8.ValidString(value) ||
		strings.ContainsFunc(value, unicode.IsControl) || !strings.ContainsAny(value, "0123456789") {
		return ""
	}
	return value
}

func optionalSingleText(attribute goipp.Attribute, tag goipp.Tag, maxLen int) (string, error) {
	if attribute.Name == "" {
		return "", nil
	}
	if len(attribute.Values) != 1 {
		return "", errors.New("must contain exactly one value")
	}
	if attribute.Values[0].T != tag {
		return "", fmt.Errorf("must use %s syntax", tag)
	}
	value, err := textValue(attribute.Values[0].V)
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if len(value) > maxLen || !utf8.ValidString(value) {
		return "", fmt.Errorf("value exceeds %d bytes or is invalid UTF-8", maxLen)
	}
	if strings.ContainsFunc(value, unicode.IsControl) {
		return "", errors.New("value contains a control character")
	}
	return value, nil
}

func textValue(value goipp.Value) (string, error) {
	switch typed := value.(type) {
	case goipp.String:
		return string(typed), nil
	case goipp.Binary:
		return string(typed), nil
	default:
		return "", fmt.Errorf("unexpected IPP value type %T", value)
	}
}

type deviceIdentity struct {
	Serial       string
	Manufacturer string
	Model        string
}

func parseDeviceID(deviceID string) (deviceIdentity, error) {
	if deviceID == "" {
		return deviceIdentity{}, nil
	}
	if !printableASCII(deviceID) {
		return deviceIdentity{}, errors.New("printer-device-id is not printable ASCII")
	}
	var identity deviceIdentity
	for _, field := range strings.Split(deviceID, ";") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		key, value, ok := strings.Cut(field, ":")
		if !ok {
			return deviceIdentity{}, errors.New("printer-device-id contains a malformed field")
		}
		value = strings.TrimSpace(value)
		switch strings.ToUpper(strings.TrimSpace(key)) {
		case "SN", "SERN", "SERIAL", "SERIALNUMBER":
			if err := setDeviceIdentityField(&identity.Serial, value, 255, "serial"); err != nil {
				return deviceIdentity{}, err
			}
		case "MFG", "MANUFACTURER":
			if err := setDeviceIdentityField(&identity.Manufacturer, value, 255, "manufacturer"); err != nil {
				return deviceIdentity{}, err
			}
		case "MDL", "MODEL":
			if err := setDeviceIdentityField(&identity.Model, value, 255, "model"); err != nil {
				return deviceIdentity{}, err
			}
		}
	}
	return identity, nil
}

func setDeviceIdentityField(target *string, value string, maxLen int, field string) error {
	if value == "" || len(value) > maxLen {
		return fmt.Errorf("printer-device-id contains an invalid %s", field)
	}
	if *target != "" && *target != value {
		return fmt.Errorf("printer-device-id contains conflicting %s values", field)
	}
	*target = value
	return nil
}

func reconcileSerials(direct, deviceID string) (string, error) {
	if direct != "" && deviceID != "" && direct != deviceID {
		return "", errors.New("IPP identity attributes contain conflicting serials")
	}
	return cmp.Or(direct, deviceID), nil
}

func parseCounter(attribute goipp.Attribute) (*int64, error) {
	if attribute.Name == "" {
		return nil, nil
	}
	if len(attribute.Values) != 1 {
		return nil, errors.New("printer-impressions-completed must contain exactly one value")
	}
	if attribute.Values[0].T != goipp.TagInteger {
		return nil, errors.New("printer-impressions-completed does not use integer syntax")
	}
	value, ok := attribute.Values[0].V.(goipp.Integer)
	if !ok || value < 0 {
		return nil, errors.New("printer-impressions-completed is not a non-negative integer")
	}
	result := int64(value)
	return &result, nil
}

func parseColorSupported(attribute goipp.Attribute) (*bool, error) {
	if attribute.Name == "" {
		return nil, nil
	}
	if len(attribute.Values) != 1 {
		return nil, errors.New("color-supported must contain exactly one value")
	}
	value := attribute.Values[0]
	if value.T != goipp.TagBoolean {
		return nil, errors.New("color-supported does not use boolean syntax")
	}
	colorSupported, ok := value.V.(goipp.Boolean)
	if !ok {
		return nil, errors.New("color-supported is not a boolean")
	}
	result := bool(colorSupported)
	return &result, nil
}

// ADR-0102
func parseSupplies(attribute goipp.Attribute, colorSupported *bool) ([]Supply, error) {
	if attribute.Name == "" {
		return nil, nil
	}
	if len(attribute.Values) > maxSupplies {
		return nil, fmt.Errorf("printer-supply exceeds %d values", maxSupplies)
	}
	supplies := make([]Supply, 0, len(attribute.Values))
	for _, value := range attribute.Values {
		if value.T != goipp.TagString {
			return nil, errors.New("printer-supply does not use octetString syntax")
		}
		raw, err := textValue(value.V)
		if err != nil {
			return nil, fmt.Errorf("printer-supply: %w", err)
		}
		fields, err := parseSupplyFields(raw)
		if err != nil {
			return nil, fmt.Errorf("printer-supply: %w", err)
		}
		typeName, err := parseSupplyType(fields)
		if err != nil {
			return nil, fmt.Errorf("printer-supply: %w", err)
		}
		if supplyClass(typeName) != "toner" {
			continue
		}
		supply, err := parseTonerSupply(fields, typeName)
		if err != nil {
			return nil, fmt.Errorf("printer-supply: %w", err)
		}
		supplies = append(supplies, supply)
	}
	if !disambiguateDuplicateSupplyNames(supplies) {
		return nil, errors.New("printer-supply duplicate toner rows lack distinct indexes")
	}
	if !completeTonerSnapshot(supplies, colorSupported) {
		return nil, errors.New("printer-supply toner set is incomplete or ambiguous")
	}
	return supplies, nil
}

// ADR-0102
func completeTonerSnapshot(supplies []Supply, colorSupported *bool) bool {
	if len(supplies) == 0 {
		return true
	}
	colors := make([]string, 0, len(supplies))
	physicalIdentities := map[string]struct{}{}
	for i := range supplies {
		if supplies[i].Class != "toner" {
			continue
		}
		color := tonerset.CanonicalName(supplies[i].Color)
		if color == "" {
			return false
		}
		identity := strings.ToLower(strings.TrimSpace(supplies[i].Class)) + "\x00" + color + "\x00" +
			strings.ToLower(strings.TrimSpace(supplies[i].Name))
		if _, duplicate := physicalIdentities[identity]; duplicate {
			return false
		}
		physicalIdentities[identity] = struct{}{}
		colors = append(colors, color)
	}
	return tonerset.Complete(colors, colorSupported)
}

func disambiguateDuplicateSupplyNames(supplies []Supply) bool {
	counts := make(map[string]int, len(supplies))
	for i := range supplies {
		counts[supplyIdentity(supplies[i])]++
	}
	usedIndexes := map[string]map[string]struct{}{}
	for i := range supplies {
		identity := supplyIdentity(supplies[i])
		if counts[identity] <= 1 {
			continue
		}
		if supplies[i].sourceIndex == "" {
			return false
		}
		if usedIndexes[identity] == nil {
			usedIndexes[identity] = map[string]struct{}{}
		}
		if _, duplicate := usedIndexes[identity][supplies[i].sourceIndex]; duplicate {
			return false
		}
		usedIndexes[identity][supplies[i].sourceIndex] = struct{}{}
		supplies[i].Name += " (" + supplies[i].sourceIndex + ")"
	}
	return true
}

func supplyIdentity(supply Supply) string {
	return strings.ToLower(strings.TrimSpace(supply.Class)) + "\x00" +
		strings.ToLower(strings.TrimSpace(supply.Color)) + "\x00" +
		strings.ToLower(strings.TrimSpace(supply.Name))
}

func parseSupplyFields(raw string) (map[string]string, error) {
	if len(raw) == 0 || len(raw) > 1024 || !printableASCII(raw) {
		return nil, errors.New("value is empty, exceeds 1024 bytes, or is not printable ASCII")
	}
	if !strings.HasSuffix(raw, ";") {
		return nil, errors.New("value is not semicolon terminated")
	}
	fields := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		if part == "" {
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok || key == "" || value == "" || strings.TrimSpace(key) != key || strings.TrimSpace(value) != value {
			return nil, errors.New("value contains a malformed key/value field")
		}
		if !supplyKeyPattern.MatchString(key) {
			return nil, errors.New("value contains an invalid key")
		}
		key = strings.ToLower(key)
		if _, exists := fields[key]; exists {
			return nil, fmt.Errorf("value contains duplicate key %q", key)
		}
		fields[key] = value
	}
	return fields, nil
}

func parseSupplyType(fields map[string]string) (string, error) {
	typeName := strings.ToLower(fields["type"])
	if !supplyAlphaPattern.MatchString(typeName) {
		return "", errors.New("value is missing a valid type")
	}
	return typeName, nil
}

func parseTonerSupply(fields map[string]string, typeName string) (Supply, error) {
	if err := validateSupplyFields(fields); err != nil {
		return Supply{}, err
	}
	color := strings.ToLower(fields["colorantname"])
	if !keywordPattern.MatchString(color) {
		return Supply{}, errors.New("value is missing a valid colorantname")
	}
	level, err := parseSupplyInteger(fields, "level")
	if err != nil {
		return Supply{}, err
	}
	maxCapacity, err := parseSupplyInteger(fields, "maxcapacity")
	if err != nil {
		return Supply{}, err
	}
	unit := strings.ToLower(fields["unit"])
	if unit != "" && !supplyAlphaPattern.MatchString(unit) {
		return Supply{}, errors.New("value contains an invalid unit")
	}
	unitCode := 0
	if unit == "percent" {
		unitCode = normalize.UnitPercent
	}
	normalized := normalize.NormalizeSupplyLevel(level, maxCapacity, unitCode)
	index, err := optionalSupplyIndex(fields)
	if err != nil {
		return Supply{}, err
	}
	supply := Supply{
		Name: strings.TrimSpace(color + " " + typeName), Class: supplyClass(typeName), Color: color,
		Pct: normalized.Pct, Status: normalized.Status, Unit: unit, sourceIndex: index,
	}
	if level >= 0 {
		value := int64(level)
		supply.LevelRaw = &value
	}
	if maxCapacity > 0 {
		value := int64(maxCapacity)
		supply.MaxCapacity = &value
	}
	return supply, nil
}

func optionalSupplyIndex(fields map[string]string) (string, error) {
	raw, exists := fields["index"]
	if !exists {
		return "", nil
	}
	value, err := strconv.ParseInt(raw, 10, 32)
	if err != nil || value < 0 {
		return "", errors.New("value contains invalid index")
	}
	return strconv.FormatInt(value, 10), nil
}

func parseSupplyInteger(fields map[string]string, key string) (int, error) {
	raw, exists := fields[key]
	if !exists {
		return 0, fmt.Errorf("value is missing %s", key)
	}
	if !supplyIntegerPattern.MatchString(raw) {
		return 0, fmt.Errorf("value contains invalid %s", key)
	}
	value, err := strconv.ParseInt(raw, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("value contains invalid %s", key)
	}
	return int(value), nil
}

func validateSupplyFields(fields map[string]string) error {
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		value := fields[key]
		switch key {
		case "colorantname":
			if !keywordPattern.MatchString(strings.ToLower(value)) {
				return errors.New("value contains an invalid colorantname")
			}
		case "type", "class", "unit", "colorantrole":
			if !supplyAlphaPattern.MatchString(value) {
				return fmt.Errorf("value contains invalid %s", key)
			}
		case "maxcapacity", "level", "index", "markerindex", "colorantindex", "coloranttonality":
			if !supplyIntegerPattern.MatchString(value) {
				return fmt.Errorf("value contains invalid %s", key)
			}
		default:
			if !supplyExtensionPattern.MatchString(value) {
				return fmt.Errorf("value contains invalid extension %s", key)
			}
		}
	}
	return nil
}

func printableASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func supplyClass(typeName string) string {
	switch {
	case strings.Contains(typeName, "waste"):
		return "waste"
	case strings.Contains(typeName, "toner"), strings.Contains(typeName, "ink"):
		return "toner"
	case strings.Contains(typeName, "drum"), strings.Contains(typeName, "developer"), strings.Contains(typeName, "photoconductor"):
		return "drum"
	case strings.Contains(typeName, "fuser"):
		return "fuser"
	default:
		return "other"
	}
}

// ADR-0102
func parseState(attribute goipp.Attribute) (string, error) {
	if attribute.Name == "" {
		return "", nil
	}
	if len(attribute.Values) != 1 {
		return "", errors.New("printer-state must contain exactly one value")
	}
	if attribute.Values[0].T != goipp.TagEnum {
		return "", errors.New("printer-state does not use enum syntax")
	}
	value, ok := attribute.Values[0].V.(goipp.Integer)
	if !ok {
		return "", errors.New("printer-state is not an enum")
	}
	switch value {
	case 3:
		return "idle", nil
	case 4:
		return "processing", nil
	case 5:
		return "stopped", nil
	default:
		return "", fmt.Errorf("printer-state contains unknown enum %d", value)
	}
}

// ADR-0102
func parseReasons(attribute goipp.Attribute, printerState string) ([]Reason, bool, error) {
	if attribute.Name == "" {
		return nil, false, nil
	}
	if len(attribute.Values) == 0 || len(attribute.Values) > maxReasons {
		return nil, false, fmt.Errorf("printer-state-reasons must contain 1..%d values", maxReasons)
	}
	seen := map[string]struct{}{}
	reasons := make([]Reason, 0, len(attribute.Values))
	hasNone := false
	for _, value := range attribute.Values {
		if value.T != goipp.TagKeyword {
			return nil, false, errors.New("printer-state-reasons does not use keyword syntax")
		}
		keyword, err := textValue(value.V)
		if err != nil {
			return nil, false, fmt.Errorf("printer-state-reasons: %w", err)
		}
		keyword = strings.ToLower(keyword)
		if !keywordPattern.MatchString(keyword) {
			return nil, false, errors.New("printer-state-reasons contains an invalid keyword")
		}
		if keyword == "none" {
			if hasNone {
				return nil, false, errors.New("printer-state-reasons contains duplicate none")
			}
			hasNone = true
			continue
		}
		identity, severity := normalizeReason(keyword, printerState)
		if _, exists := seen[identity]; exists {
			return nil, false, errors.New("printer-state-reasons contains a duplicate condition")
		}
		seen[identity] = struct{}{}
		reasons = append(reasons, Reason{Keyword: identity, Severity: severity})
	}
	if hasNone && len(reasons) > 0 {
		return nil, false, errors.New("printer-state-reasons combines none with active reasons")
	}
	return reasons, true, nil
}

func normalizeReason(keyword, printerState string) (string, int32) {
	switch {
	case strings.HasSuffix(keyword, "-error"):
		return strings.TrimSuffix(keyword, "-error"), 3
	case strings.HasSuffix(keyword, "-warning"):
		return strings.TrimSuffix(keyword, "-warning"), 4
	case strings.HasSuffix(keyword, "-report"):
		return strings.TrimSuffix(keyword, "-report"), 1
	case printerState == "stopped":
		return keyword, 3
	case printerState == "idle", printerState == "processing":
		return keyword, 4
	default:
		return keyword, 1
	}
}
