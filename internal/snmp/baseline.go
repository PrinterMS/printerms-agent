package snmp

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/normalize"
	"github.com/PrinterMS/printerms-agent/internal/vendor"
)

const prtMarkerSuppliesEntry = "1.3.6.1.2.1.43.11.1.1"

type Supply struct {
	Description string
	Class       string
	Color       string
	Pct         *int16
	Status      string
	LevelRaw    *int64
	MaxCapacity *int64
	Unit        string
	sourceIndex string
}

type Baseline struct {
	SysObjectID            string
	SysDescr               string
	Manufacturer           string
	Model                  string
	Firmware               string
	Serial                 string
	TotalCount             *int64
	CounterUnit            string
	UptimeSec              *int64
	PrinterStatus          string
	PrinterStatusAvailable bool
	ErrorBits              []string
	Supplies               []Supply
}

func CollectBaseline(sess Session) (Baseline, error) {
	b, err := CollectBaselineScalars(sess)
	if err != nil {
		return Baseline{}, err
	}
	supplies, err := strictWalk(sess, prtMarkerSuppliesEntry)
	if err != nil {
		return Baseline{}, err
	}
	b.Supplies = collectSupplies(supplies, colorantMap(sess))
	return b, nil
}

// ADR-0113
func CollectBaselineScalars(sess Session) (Baseline, error) {
	scalars, err := strictGet(sess, []string{
		OIDSysDescr, OIDSysObjectID, OIDSysUpTime, OIDHrDeviceDescr,
		OIDHrPrinterStatus, OIDHrPrinterDetectedErrorState,
		OIDPrtGeneralSerialNumber, OIDPrtMarkerLifeCount, OIDPrtMarkerCounterUnit,
	})
	if err != nil {
		return Baseline{}, err
	}

	var b Baseline
	b.SysDescr = getStr(scalars, OIDSysDescr)
	b.SysObjectID = getStr(scalars, OIDSysObjectID)
	b.Manufacturer = vendor.Detect(b.SysObjectID, b.SysDescr)
	b.Model = resolveModel(scalars, b.SysDescr)
	b.Firmware = normalize.PrinterFirmware(b.SysDescr, getStr(scalars, OIDHrDeviceDescr))
	if b.Firmware == "" {
		b.Firmware = collectVendorFirmware(sess, b.Manufacturer)
	}
	b.Serial, _ = strictIdentityText(getStr(scalars, OIDPrtGeneralSerialNumber), 256)
	b.TotalCount = getCounter32(scalars, OIDPrtMarkerLifeCount)
	if unit := getInt(scalars, OIDPrtMarkerCounterUnit); unit != nil {
		b.CounterUnit = SupplyUnitName(*unit)
	}
	if ticks := getInt(scalars, OIDSysUpTime); ticks != nil {
		secs := *ticks / 100
		b.UptimeSec = &secs
	}
	status := int64(2)
	if s := getInt(scalars, OIDHrPrinterStatus); s != nil && *s >= 1 && *s <= 5 {
		status = *s
		b.PrinterStatusAvailable = true
	}
	b.PrinterStatus = normalize.PrinterStatusName(int(status))
	b.ErrorBits = normalize.DecodeErrorState(getBytes(scalars, OIDHrPrinterDetectedErrorState))
	return b, nil
}

// ADR-0114
var vendorFirmwareOIDs = map[string][]string{
	"Konica Minolta": {kmFirmwareOID},
	"Ricoh":          {"1.3.6.1.4.1.367.3.2.1.1.1.2.0"},
	"Canon":          {"1.3.6.1.4.1.1602.1.1.1.4.0"},
	"Kyocera":        {"1.3.6.1.4.1.1347.43.5.4.1.5.1.1"},
	"HP":             {"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.6.0", "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.5.0"},
	"Brother":        {"1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.17.0"},
	"Lexmark":        {"1.3.6.1.4.1.641.2.1.2.1.4.1"},
}

// ADR-0114
func collectVendorFirmware(sess Session, manufacturer string) string {
	for _, oid := range vendorFirmwareOIDs[manufacturer] {
		if value := readFirmwareScalar(sess, oid); value != "" {
			return value
		}
	}
	return ""
}

const kmFirmwareOID = "1.3.6.1.2.1.43.15.1.1.6.1.1"

// ADR-0114
var kmFirmwarePattern = regexp.MustCompile(`^[A-Z0-9]{6,8}-[0-9A-Z]{2,4}-[0-9A-Z]{2,4}-[0-9A-Z]{1,4}$`)

// ADR-0114
func readFirmwareScalar(sess Session, oid string) string {
	pdus, err := strictGet(sess, []string{oid})
	if err != nil {
		return ""
	}
	pdu, found := firstByOID(pdus, oid)
	if !found || pdu.IsInt {
		return ""
	}
	value, valid := strictIdentityText(string(StripHPSymbolSet(oid, pdu.Bytes)), 256)
	if !valid || !strings.ContainsAny(value, "0123456789") {
		return ""
	}
	if oid == kmFirmwareOID && !kmFirmwarePattern.MatchString(value) {
		return ""
	}
	return value
}

type Counters struct {
	Total         *int64
	TotalUnit     string
	TotalWrapBits uint8
	UptimeSec     *int64
}

func CollectCounters(sess Session) (Counters, error) {
	scalars, err := strictGet(sess, []string{
		OIDPrtMarkerLifeCount, OIDPrtMarkerCounterUnit, OIDSysUpTime,
	})
	if err != nil {
		return Counters{}, err
	}
	c := Counters{
		Total:         getCounter32(scalars, OIDPrtMarkerLifeCount),
		TotalUnit:     markerCounterUnitName(getInt(scalars, OIDPrtMarkerCounterUnit)),
		TotalWrapBits: 32,
	}
	if c.Total == nil {
		c.TotalWrapBits = 0
	}
	if ticks := getInt(scalars, OIDSysUpTime); ticks != nil {
		secs := *ticks / 100
		c.UptimeSec = &secs
	}
	if c.Total == nil {
		marker, markerErr := CollectMarkerCounter(sess)
		c.Total, c.TotalUnit, err = marker.Total, marker.Unit, markerErr
		if c.Total != nil {
			c.TotalWrapBits = 32
		}
		if err != nil {
			return c, err
		}
	}
	return c, nil
}

const (
	CounterUnitImpressions = "impressions"
	CounterUnitSheets      = "sheets"
)

type MarkerCounter struct {
	Total *int64
	Unit  string
}

func markerCounterUnitName(unit *int64) string {
	if unit == nil {
		return ""
	}
	switch *unit {
	case 7:
		return CounterUnitImpressions
	case 8:
		return CounterUnitSheets
	default:
		return ""
	}
}

// ADR-0113
func CollectMarkerCounter(sess Session) (MarkerCounter, error) {
	pdus, err := strictWalk(sess, OIDPrtMarkerLifeCountColumn)
	if err != nil {
		return MarkerCounter{}, err
	}
	if len(pdus) == 0 {
		return MarkerCounter{}, nil
	}
	if len(pdus) != 1 {
		return MarkerCounter{}, errors.New("standard marker counter table has multiple ambiguous rows")
	}
	if !pdus[0].IsInt || pdus[0].Int < 0 || pdus[0].Int > maxCounter32 {
		return MarkerCounter{}, errors.New("standard marker counter row is not a valid Counter32")
	}
	value := pdus[0].Int
	result := MarkerCounter{Total: &value}
	units, unitErr := strictWalk(sess, OIDPrtMarkerCounterUnitColumn)
	if unitErr != nil {
		return result, nil
	}
	row := strings.TrimPrefix(pdus[0].OID, ".")
	suffix, ok := strings.CutPrefix(row, OIDPrtMarkerLifeCountColumn+".")
	if !ok {
		return MarkerCounter{}, errors.New("standard marker counter row has an invalid index")
	}
	if unit, present := indexBySuffix(OIDPrtMarkerCounterUnitColumn, units)[suffix]; present && unit.IsInt {
		result.Unit = markerCounterUnitName(&unit.Int)
	}
	return result, nil
}

func CollectMarkerLifeCount(sess Session) (*int64, error) {
	marker, err := CollectMarkerCounter(sess)
	return marker.Total, err
}

// ADR-0113
func CollectStandardSerial(sess Session) string {
	pdus, err := strictWalk(sess, OIDPrtGeneralSerialNumberColumn)
	if err != nil {
		return ""
	}
	serial := ""
	for i := range pdus {
		candidate, ok := strictIdentityText(strings.TrimSpace(pdus[i].String()), 256)
		if !ok || candidate == "" {
			continue
		}
		if serial != "" && serial != candidate {
			return ""
		}
		serial = candidate
	}
	return serial
}

type Status struct {
	PrinterStatus               string
	ErrorBits                   []string
	PageTotal                   *int64
	DetectedErrorStateAvailable bool
	ConsoleText                 string
	Alerts                      []Alert
	AlertsOK                    bool
	AlertsAvailable             bool
	ConsoleAvailable            bool
	VendorErrorsAvailable       bool
	VendorFaults                []ScalarFault
}

// ADR-0113
func CollectStatus(sess Session) (Status, error) {
	statusCode := int64(2)
	out := Status{PrinterStatus: normalize.PrinterStatusName(int(statusCode))}
	scalars, scalarErr := strictGet(sess, []string{
		OIDHrPrinterStatus, OIDHrPrinterDetectedErrorState, OIDPrtMarkerLifeCount, OIDPrtMarkerCounterUnit,
	})
	if scalarErr == nil {
		if s := getInt(scalars, OIDHrPrinterStatus); s != nil {
			statusCode = *s
		}
		out.PrinterStatus = normalize.PrinterStatusName(int(statusCode))
		out.ErrorBits = normalize.DecodeErrorState(getBytes(scalars, OIDHrPrinterDetectedErrorState))
		if markerCounterUnitName(getInt(scalars, OIDPrtMarkerCounterUnit)) == CounterUnitImpressions {
			out.PageTotal = getCounter(scalars, OIDPrtMarkerLifeCount)
		}
		out.DetectedErrorStateAvailable = hasOID(scalars, OIDHrPrinterDetectedErrorState)
	}
	if alerts, complete, alertsErr := CollectAlerts(sess); alertsErr == nil {
		out.Alerts = alerts
		out.AlertsOK = complete
		out.AlertsAvailable = true
	}
	if console, consoleErr := CollectConsoleText(sess); consoleErr == nil {
		out.ConsoleText = console
		out.ConsoleAvailable = true
	}
	if scalarErr != nil && len(out.Alerts) == 0 && out.ConsoleText == "" {
		return out, scalarErr
	}
	return out, nil
}

// ADR-0113
func CollectStatusWithDefinitions(
	sess Session,
	strategy string,
	scalarDefinitions []modeldefs.ScalarErrorDefinition,
	indexedDefinition *modeldefs.IndexedErrorDefinition,
) (Status, error) {
	status, err := CollectStatus(sess)
	var faults []ScalarFault
	var complete bool
	switch strategy {
	case modeldefs.ErrorStrategyScalarV1:
		faults, complete = collectScalarErrors(sess, scalarDefinitions)
	case modeldefs.ErrorStrategyIndexedV1:
		faults, complete = collectIndexedErrors(sess, indexedDefinition)
	default:
		return status, err
	}
	if !complete {
		return status, err
	}
	if err != nil {
		status = Status{PrinterStatus: "unknown"}
	}
	status.VendorErrorsAvailable = true
	status.VendorFaults = faults
	descriptions := make([]string, 0, len(faults))
	for i := range faults {
		descriptions = append(descriptions, faults[i].Description)
	}
	text := sanitizeAlertText(strings.Join(descriptions, " / "))
	if text == "" {
		return status, nil
	}
	if status.ConsoleText == "" {
		status.ConsoleText = text
	} else {
		status.ConsoleText = sanitizeAlertText(status.ConsoleText + " / " + text)
	}
	return status, nil
}

func hasOID(pdus []PDU, oid string) bool {
	_, ok := firstByOID(pdus, oid)
	return ok
}

func CollectSupplies(sess Session) ([]Supply, error) {
	sess = memoizeWalks(sess)
	pdus, err := strictWalk(sess, prtMarkerSuppliesEntry)
	if err != nil {
		return nil, err
	}
	return collectSupplies(pdus, colorantMap(sess)), nil
}

// ADR-0113
func colorantMap(sess Session) map[string]string {
	table, err := strictWalk(sess, OIDPrtMarkerColorantVal)
	if err != nil {
		return nil
	}
	prefix := strings.TrimPrefix(OIDPrtMarkerColorantVal, ".") + "."
	out := map[string]string{}
	for _, p := range table {
		suffix, ok := strings.CutPrefix(strings.TrimPrefix(p.OID, "."), prefix)
		if !ok {
			continue
		}
		if !validTwoPartTableSuffix(suffix) {
			continue
		}
		out[suffix] = p.String()
	}
	return out
}

func collectSupplies(pdus []PDU, colorants map[string]string) []Supply {
	descriptions := indexBySuffix(ColSuppliesDescription, pdus)
	levels := indexBySuffix(ColSuppliesLevel, pdus)
	capacities := indexBySuffix(ColSuppliesMaxCapacity, pdus)
	units := indexBySuffix(ColSuppliesSupplyUnit, pdus)
	types := indexBySuffix(ColSuppliesType, pdus)
	colorantIndexes := indexBySuffix(ColSuppliesColorantIdx, pdus)

	var out []Supply
	for _, idx := range supplyRowSuffixes(descriptions, levels, capacities, units, types, colorantIndexes) {
		description := strings.TrimSpace(decodeLegacyText(descriptions[idx].String()))
		class := classFor(types[idx], description)
		color := resolveColor(idx, colorantIndexes[idx], colorants, description)
		if description == "" {
			if class != "toner" {
				continue
			}
			description = syntheticTonerName(color, idx)
		}
		rawLevel := intOr(levels[idx], normalize.LevelUnknown)
		rawCapacity := intOr(capacities[idx], normalize.LevelUnknown)
		unitCode := intOr(units[idx], 0)
		normalized := normalize.NormalizeSupplyLevel(int(rawLevel), int(rawCapacity), int(unitCode))

		s := Supply{
			Description: description,
			Class:       class,
			Color:       color,
			Pct:         normalized.Pct,
			Status:      normalized.Status,
			Unit:        SupplyUnitName(unitCode),
			sourceIndex: idx,
		}
		if p, ok := levels[idx]; ok && p.IsInt && p.Int >= 0 {
			v := p.Int
			s.LevelRaw = &v
		}
		if p, ok := capacities[idx]; ok && p.IsInt && p.Int > 0 {
			v := p.Int
			s.MaxCapacity = &v
		}
		out = append(out, s)
	}
	return disambiguateSupplyDescriptions(out)
}

func disambiguateSupplyDescriptions(supplies []Supply) []Supply {
	counts := make(map[string]int, len(supplies))
	for i := range supplies {
		counts[supplyDescriptionIdentity(supplies[i])]++
	}
	for i := range supplies {
		if counts[supplyDescriptionIdentity(supplies[i])] > 1 {
			supplies[i].Description += " (" + supplies[i].sourceIndex + ")"
		}
	}
	return supplies
}

func supplyDescriptionIdentity(supply Supply) string {
	return strings.ToLower(strings.TrimSpace(supply.Class)) + "\x00" +
		strings.ToLower(strings.TrimSpace(supply.Color)) + "\x00" +
		strings.ToLower(strings.TrimSpace(supply.Description))
}

func supplyRowSuffixes(columns ...map[string]PDU) []string {
	rows := map[string]PDU{}
	for _, column := range columns {
		for suffix := range column {
			rows[suffix] = PDU{}
		}
	}
	return sortedSuffixes(rows)
}

func syntheticTonerName(color, rowSuffix string) string {
	if color == "" {
		return fmt.Sprintf("Toner (%s)", rowSuffix)
	}
	return fmt.Sprintf("%s Toner (%s)", color, rowSuffix)
}

func resolveModel(scalars []PDU, sysDescr string) string {
	if model := normalize.PrinterModel(getStr(scalars, OIDHrDeviceDescr)); model != "" {
		return model
	}
	return normalize.PrinterModel(sysDescr)
}

func classFor(typePDU PDU, description string) string {
	if typePDU.IsInt {
		if c, ok := supplyTypeClass[typePDU.Int]; ok {
			return c
		}
	}
	return classFromDescription(description)
}

// ADR-0113
func classFromDescription(description string) string {
	lower := strings.ToLower(description)
	switch {
	case strings.Contains(lower, "staple") || strings.Contains(lower, "stitch"):
		return "other"
	case strings.Contains(lower, "waste"):
		return "waste"
	case strings.Contains(lower, "drum") || strings.Contains(lower, "photoconductor") || strings.Contains(lower, "imaging"):
		return "drum"
	case strings.Contains(lower, "fuser"):
		return "fuser"
	case strings.Contains(lower, "toner") || strings.Contains(lower, "ink") || strings.Contains(lower, "cartridge"):
		return "toner"
	default:
		return "other"
	}
}

// ADR-0113
func resolveColor(supplySuffix string, colorantPDU PDU, colorants map[string]string, description string) string {
	if colorantPDU.IsInt && colorants != nil {
		if key, ok := colorantKeyForSupply(supplySuffix, colorantPDU.Int); ok {
			if c := colorFromColorant(colorants[key]); c != "" {
				return c
			}
		}
	}
	return colorFromDescription(description)
}

func colorantKeyForSupply(supplySuffix string, colorantIndex int64) (string, bool) {
	if colorantIndex <= 0 || !validTwoPartTableSuffix(supplySuffix) {
		return "", false
	}
	separator := strings.LastIndexByte(supplySuffix, '.')
	return supplySuffix[:separator+1] + strconv.FormatInt(colorantIndex, 10), true
}

func validTwoPartTableSuffix(suffix string) bool {
	components := strings.Split(suffix, ".")
	if len(components) != 2 {
		return false
	}
	for _, component := range components {
		if component == "" {
			return false
		}
		for _, character := range component {
			if character < '0' || character > '9' {
				return false
			}
		}
	}
	return true
}

func colorFromColorant(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "black":
		return "Black"
	case "cyan":
		return "Cyan"
	case "magenta":
		return "Magenta"
	case "yellow":
		return "Yellow"
	default:
		return ""
	}
}

// ADR-0113
func colorFromDescription(description string) string {
	lower := strings.ToLower(description)
	switch {
	case strings.Contains(lower, "black") || strings.Contains(lower, "(k)") || strings.HasSuffix(lower, " k") ||
		strings.Contains(lower, "fekete"):
		return "Black"
	case strings.Contains(lower, "cyan") || strings.Contains(lower, "cián"):
		return "Cyan"
	case strings.Contains(lower, "magenta") || strings.Contains(lower, "bíbor"):
		return "Magenta"
	case strings.Contains(lower, "yellow") || strings.Contains(lower, "sárga"):
		return "Yellow"
	default:
		return ""
	}
}

var supplyUnitNames = map[int64]string{
	1: "other", 3: "tenThousandthsOfInches", 4: "micrometers", 7: "impressions", 8: "sheets",
	11: "hours", 13: "tenthsOfGrams", 14: "hundredthsOfFluidOunces", 15: "tenthsOfMilliliters",
	16: "feet", 17: "meters", 18: "items", 19: "percent",
}

func SupplyUnitName(u int64) string { return supplyUnitNames[u] }

func getStr(pdus []PDU, oid string) string {
	if p, ok := firstByOID(pdus, oid); ok {
		return p.String()
	}
	return ""
}

func getBytes(pdus []PDU, oid string) []byte {
	if p, ok := firstByOID(pdus, oid); ok {
		return p.Bytes
	}
	return nil
}

func getInt(pdus []PDU, oid string) *int64 {
	if p, ok := firstByOID(pdus, oid); ok && p.IsInt {
		v := p.Int
		return &v
	}
	return nil
}

// ADR-0113
func getCounter(pdus []PDU, oid string) *int64 {
	v := getInt(pdus, oid)
	if v == nil || *v < 0 {
		return nil
	}
	return v
}

const maxCounter32 int64 = 1<<32 - 1

// ADR-0113
func getCounter32(pdus []PDU, oid string) *int64 {
	v := getCounter(pdus, oid)
	if v == nil || *v > maxCounter32 {
		return nil
	}
	return v
}

func intOr(p PDU, def int64) int64 {
	if p.IsInt {
		return p.Int
	}
	return def
}
