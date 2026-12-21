package snmp

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

const (
	ricohRoot   = "1.3.6.1.4.1.367.3.2.1"
	kyoceraRoot = "1.3.6.1.4.1.1347.42"
	hpRoot      = "1.3.6.1.4.1.11.2.3.9.4.2.1"
	canonRoot   = "1.3.6.1.4.1.1602.1.11.1"

	kmRoot            = "1.3.6.1.4.1.18334.1.1.1.5.7.2"
	xeroxValueCol     = "1.3.6.1.4.1.253.8.53.13.2.1.6"
	xeroxLabelCol     = "1.3.6.1.4.1.253.8.53.13.2.1.8"
	lexmarkTypeCol    = "1.3.6.1.4.1.641.6.4.2.1.1.2"
	lexmarkValueCol   = "1.3.6.1.4.1.641.6.4.2.1.1.4"
	lexmarkScanCol    = "1.3.6.1.4.1.641.6.4.3.1.1.4"
	sharpValueCol     = "1.3.6.1.4.1.2385.1.1.19.2.1.3"
	sharpNameCol      = "1.3.6.1.4.1.2385.1.1.19.2.1.4"
	sharpPageCounters = sharpValueCol + ".5.4"
	okiUnitRow        = "1.3.6.1.4.1.2001.1.1.1.1.100.1.1.1"
	pantumRoot        = "1.3.6.1.4.1.40093"

	kyoceraModelOID = "1.3.6.1.4.1.1347.43.5.1.1.1.1"

	kyoceraScanOID = "1.3.6.1.4.1.1347.46.10.1.1.5.3"

	hpScanADFOID     = hpRoot + ".2.2.1.44.0"
	hpScanFlatbedOID = hpRoot + ".2.2.1.74.0"
	hpScanSimplexCol = hpRoot + ".1.16.2.1.1"
	hpScanDuplexCol  = hpRoot + ".1.16.2.1.3"
)

// ADR-0540
type VendorCounters struct {
	Total                     *int64
	Mono                      *int64
	Color                     *int64
	Print                     *int64
	Copy                      *int64
	Scan                      *int64
	Fax                       *int64
	ScanSource                string
	Serial                    string
	Model                     string
	TotalIncludesUnsplitPages bool
	TotalIsMarkerLife         bool
	SplitWithheld             bool
	ColorWithheld             bool
	TotalWithheld             bool
}

func (v VendorCounters) HasSplit() bool { return v.Mono != nil || v.Color != nil }

func (v VendorCounters) SplitReported() bool { return v.HasSplit() || v.SplitWithheld }

func (v VendorCounters) ColorObserved() bool { return v.Color != nil || v.ColorWithheld }

func CollectVendorCounters(sess Session, manufacturer string) (VendorCounters, bool) {
	return CollectVendorCountersWithDefinition(sess, manufacturer, "builtin:auto", nil)
}

func CollectVendorCountersWithDefinition(
	sess Session,
	manufacturer, strategy string,
	definition *modeldefs.ScalarCounterDefinition,
) (VendorCounters, bool) {
	return CollectVendorCountersWithDefinitions(sess, manufacturer, strategy, definition, nil)
}

func CollectVendorCountersWithDefinitions(
	sess Session,
	manufacturer, strategy string,
	scalarDefinition *modeldefs.ScalarCounterDefinition,
	indexedDefinition *modeldefs.IndexedCounterDefinition,
) (VendorCounters, bool) {
	strategy = resolveCounterStrategy(manufacturer, strategy)
	var counters VendorCounters
	var supported bool
	switch strategy {
	case "builtin:standard", "":
		return VendorCounters{}, false
	case "builtin:ricoh":
		counters, supported = collectRicohCounters(sess), true
	case "builtin:kyocera":
		counters, supported = collectKyoceraCounters(sess), true
	case "builtin:hp":
		counters, supported = collectHPCounters(sess), true
	case "builtin:canon":
		counters, supported = collectCanonCounters(sess), true
	case "builtin:konica-minolta":
		counters, supported = collectKonicaMinoltaCounters(sess), true
	case "builtin:xerox":
		counters, supported = collectXeroxCounters(sess), true
	case "builtin:lexmark":
		counters, supported = collectLexmarkCounters(sess), true
	case "builtin:sharp":
		counters, supported = collectSharpCounters(sess), true
	case "builtin:brother":
		counters, supported = collectBrotherCounters(sess), true
	case "builtin:oki":
		counters, supported = collectOKICounters(sess), true
	case "builtin:pantum":
		counters, supported = collectPantumCounters(sess), true
		counters.TotalIsMarkerLife = true
	case "builtin:epson":
		counters, supported = collectEpsonCounters(sess), true
	case modeldefs.CounterStrategyScalarV1:
		if scalarDefinition == nil {
			return VendorCounters{}, false
		}
		counters, supported = collectScalarCounters(sess, scalarDefinition), true
	case modeldefs.CounterStrategyIndexedV1:
		if indexedDefinition == nil {
			return VendorCounters{}, false
		}
		counters, supported = collectIndexedCounters(sess, indexedDefinition), true
	default:
		return VendorCounters{}, false
	}
	counters = sanitizeVendorCounters(counters)
	switch {
	case counters.Scan == nil:
		counters.ScanSource = ""
	case counters.ScanSource == "":
		counters.ScanSource = strategy
	}
	return counters, supported
}

func resolveCounterStrategy(manufacturer, strategy string) string {
	if strategy == "" || strategy == "builtin:auto" {
		return defaultCounterStrategy(manufacturer)
	}
	return strategy
}

func defaultCounterStrategy(manufacturer string) string {
	switch manufacturer {
	case "Ricoh":
		return "builtin:ricoh"
	case "Kyocera":
		return "builtin:kyocera"
	case "HP":
		return "builtin:hp"
	case "Canon":
		return "builtin:canon"
	case "Konica Minolta", "Konica", "Minolta":
		return "builtin:konica-minolta"
	case "Xerox":
		return "builtin:xerox"
	case "Lexmark":
		return "builtin:lexmark"
	case "Sharp":
		return "builtin:sharp"
	case "Brother":
		return "builtin:brother"
	case "OKI":
		return "builtin:oki"
	case "Pantum":
		return "builtin:pantum"
	case "Epson":
		return "builtin:epson"
	default:
		return ""
	}
}

func sanitizeVendorCounters(counters VendorCounters) VendorCounters {
	counters.Total = nonNegativeCounter(counters.Total)
	counters.Mono = nonNegativeCounter(counters.Mono)
	counters.Color = nonNegativeCounter(counters.Color)
	counters.Print = nonNegativeCounter(counters.Print)
	counters.Copy = nonNegativeCounter(counters.Copy)
	counters.Scan = nonNegativeCounter(counters.Scan)
	counters.Fax = nonNegativeCounter(counters.Fax)
	return counters
}

func nonNegativeCounter(value *int64) *int64 {
	if value == nil || *value < 0 {
		return nil
	}
	return value
}

var pantumSerialOIDs = []string{
	pantumRoot + ".1.1.1.5",
	pantumRoot + ".6.1.2",
	pantumRoot + ".10.1.1.4",
}

// ADR-0540
func VendorSerialOIDs(manufacturer string) []string {
	switch manufacturer {
	case "HP":
		return []string{hpRoot + ".1.3.3.0"}
	case "Ricoh":
		return []string{ricohRoot + ".2.1.4.0"}
	case "Pantum":
		return append([]string(nil), pantumSerialOIDs...)
	default:
		return nil
	}
}

// ADR-0111 ADR-0540
func collectRicohCounters(sess Session) VendorCounters {
	totalOID := ricohRoot + ".2.19.1.0"
	printerOID := ricohRoot + ".2.19.2.0"
	faxOID := ricohRoot + ".2.19.3.0"
	copyOID := ricohRoot + ".2.19.4.0"
	serialOID := ricohRoot + ".2.1.4.0"
	modelOID := ricohRoot + ".1.1.1.0"
	scalars, err := strictGet(sess, []string{totalOID, printerOID, faxOID, copyOID, serialOID, modelOID})
	if err != nil {
		return VendorCounters{}
	}
	vc := VendorCounters{
		Total:  getInt(scalars, totalOID),
		Print:  getInt(scalars, printerOID),
		Fax:    getInt(scalars, faxOID),
		Copy:   getInt(scalars, copyOID),
		Serial: strings.TrimSpace(getStr(scalars, serialOID)),
		Model:  strings.TrimSpace(getStr(scalars, modelOID)),
	}
	mono, color, scan, scanSource := ricohCountersByType(sess, vc.Total)
	vc.setSplit(mono, color)
	vc.Scan, vc.ScanSource = scan.value, scanSource
	return vc
}

// ADR-0540
func ricohCountersByType(sess Session, total *int64) (mono, color, scan meter, scanSource string) {
	byType := walkByType(sess, ricohRoot+".2.19.5.1.2", ricohRoot+".2.19.5.1.9")
	color = byType[608].or(sumMeters(byType[403], byType[203]))
	mono = byType[609]
	if !mono.seen {
		parts := sumMeters(byType[811], byType[821], byType[830])
		bwRows := parts.seen || byType[401].seen || byType[201].seen
		bwEngine := !color.ambiguous && (color.value == nil || *color.value == 0)
		switch {
		case parts.ambiguous:
			mono = parts
		case bwEngine && bwRows && total != nil:
			engineTotal := *total
			mono = meter{value: &engineTotal, seen: true}
		default:
			mono = parts
		}
	}
	scan = sumMeters(byType[874], byType[873])
	if scan.value != nil {
		_, scanSource = sumNamedParts("ricoh", namedPart{"874", byType[874].value}, namedPart{"873", byType[873].value})
	}
	return mono, color, scan, scanSource
}

// ADR-0111 ADR-0540
func collectKyoceraCounters(sess Session) VendorCounters {
	monoPrint := kyoceraRoot + ".3.1.2.1.1.1.1"
	monoCopy := kyoceraRoot + ".3.1.2.1.1.2.1"
	colorPrint := kyoceraRoot + ".3.1.2.1.1.1.3"
	colorCopy := kyoceraRoot + ".3.1.2.1.1.2.3"
	scalars, err := strictGet(sess, []string{monoPrint, monoCopy, colorPrint, colorCopy, kyoceraModelOID, OIDPrtMarkerLifeCount, kyoceraScanOID})
	if err != nil {
		return VendorCounters{}
	}
	return VendorCounters{
		Total: getInt(scalars, OIDPrtMarkerLifeCount),
		Mono:  sumPtr(getInt(scalars, monoPrint), getInt(scalars, monoCopy)),
		Color: sumPtr(getInt(scalars, colorPrint), getInt(scalars, colorCopy)),
		Scan:  getInt(scalars, kyoceraScanOID),
		Model: strings.TrimSpace(getStr(scalars, kyoceraModelOID)),
	}
}

// ADR-0111 ADR-0540
func collectHPCounters(sess Session) VendorCounters {
	totalOID := hpRoot + ".4.1.2.5.0"
	monoOID := hpRoot + ".4.1.2.6.0"
	colorOID := hpRoot + ".4.1.2.7.0"
	serialOID := hpRoot + ".1.3.3.0"
	modelOID := hpRoot + ".1.3.2.0"
	scalars, err := strictGet(sess, []string{totalOID, monoOID, colorOID, serialOID, modelOID, hpScanADFOID, hpScanFlatbedOID})
	if err != nil {
		return VendorCounters{}
	}
	vc := VendorCounters{
		Total:  getInt(scalars, totalOID),
		Mono:   getInt(scalars, monoOID),
		Color:  getInt(scalars, colorOID),
		Serial: strings.TrimSpace(string(StripHPSymbolSet(serialOID, getBytes(scalars, serialOID)))),
		Model:  strings.TrimSpace(string(StripHPSymbolSet(modelOID, getBytes(scalars, modelOID)))),
	}
	vc.Scan, vc.ScanSource = sumNamedParts("hp", namedPart{"adf", getInt(scalars, hpScanADFOID)},
		namedPart{"flatbed", getInt(scalars, hpScanFlatbedOID)})
	if vc.Scan == nil {
		vc.Scan, vc.ScanSource = hpScanBySize(sess)
	}
	return vc
}

// ADR-0540
func hpScanBySize(sess Session) (*int64, string) {
	var sum *int64
	for _, col := range []string{hpScanSimplexCol, hpScanDuplexCol} {
		table, err := strictWalk(sess, col)
		if err != nil {
			return nil, ""
		}
		for _, p := range table {
			if p.IsInt {
				sum = sumPtrN(sum, &p.Int)
			}
		}
	}
	return sum, "hp:sizes"
}

type namedPart struct {
	name  string
	value *int64
}

func sumNamedParts(pack string, parts ...namedPart) (*int64, string) {
	var sum *int64
	var names []string
	for _, part := range parts {
		if part.value != nil {
			sum = sumPtrN(sum, part.value)
			names = append(names, part.name)
		}
	}
	if sum == nil {
		return nil, ""
	}
	return sum, pack + ":" + strings.Join(names, "+")
}

const (
	canonFullValueCol     = canonRoot + ".4.1.4"
	canonSelectedValueCol = canonRoot + ".3.1.4"
)

// ADR-0111 ADR-0540
func collectCanonCounters(sess Session) VendorCounters {
	table, full, ok := canonCounterTable(sess)
	if !ok {
		return VendorCounters{}
	}
	vc := VendorCounters{
		Mono:  canonType(table, "108"),
		Color: sumPtr(canonType(table, "122"), canonType(table, "123")),
		Print: canonType(table, "301"),
		Scan:  canonType(table, "501"),
	}
	if full {
		vc.Total = canonType(table, "101")
	}
	if vc.Mono == nil {
		vc.Mono = sumPtr(canonType(table, "112"), canonType(table, "113"))
	}
	if type105 := canonType(table, "105"); type105 != nil && vc.Total != nil && vc.Mono != nil && *vc.Total == *type105+*vc.Mono {
		vc.Color = type105
	}
	return canonVerifiedSplit(vc, full)
}

// ADR-0540
func canonCounterTable(sess Session) (table map[string]PDU, full, ok bool) {
	rows, err := strictWalk(sess, canonFullValueCol)
	if err != nil {
		return nil, false, false
	}
	if len(rows) > 0 {
		return indexBySuffix(canonFullValueCol, rows), true, true
	}
	rows, err = strictWalk(sess, canonSelectedValueCol)
	if err != nil {
		return nil, false, false
	}
	return indexBySuffix(canonSelectedValueCol, rows), false, true
}

// ADR-0540
func canonVerifiedSplit(vc VendorCounters, full bool) VendorCounters {
	if vc.Color == nil || *vc.Color == 0 {
		vc.Mono, vc.Color = nil, nil
		return vc
	}
	if full && (vc.Total == nil || vc.Mono == nil || *vc.Mono+*vc.Color != *vc.Total) {
		vc.Mono, vc.Color = nil, nil
		vc.SplitWithheld, vc.ColorWithheld = true, true
	}
	return vc
}

func canonType(table map[string]PDU, counterType string) *int64 {
	if p, ok := table[counterType]; ok {
		return intValue(p)
	}
	if p, ok := table[counterType+".0"]; ok {
		return intValue(p)
	}
	return nil
}

func intValue(p PDU) *int64 {
	if p.IsInt {
		v := p.Int
		return &v
	}
	return nil
}

func sumPtr(a, b *int64) *int64 {
	if a == nil && b == nil {
		return nil
	}
	var sum int64
	if a != nil {
		sum += *a
	}
	if b != nil {
		sum += *b
	}
	return &sum
}

func sumPtrN(vals ...*int64) *int64 {
	var sum int64
	found := false
	for _, v := range vals {
		if v != nil {
			sum += *v
			found = true
		}
	}
	if !found {
		return nil
	}
	return &sum
}

func firstInt(vals ...*int64) *int64 {
	for _, v := range vals {
		if v != nil {
			return v
		}
	}
	return nil
}

func firstPositive(vals ...*int64) *int64 {
	for _, v := range vals {
		if v != nil && *v > 0 {
			return v
		}
	}
	return firstInt(vals...)
}

// ADR-0540
func walkByType(sess Session, typeCol, valueCol string) map[int64]meter {
	out := map[int64]meter{}
	typeTable, typeErr := strictWalk(sess, typeCol)
	valueTable, valueErr := strictWalk(sess, valueCol)
	if typeErr != nil || valueErr != nil {
		return out
	}
	types := indexBySuffix(typeCol, typeTable)
	values := indexBySuffix(valueCol, valueTable)
	for suffix, valuePDU := range values {
		if typePDU, ok := types[suffix]; ok && typePDU.IsInt {
			m := out[typePDU.Int]
			m.add(intValue(valuePDU))
			out[typePDU.Int] = m
		}
	}
	return out
}

func sumWalk(sess Session, col string) *int64 {
	table, err := strictWalk(sess, col)
	if err != nil {
		return nil
	}
	var sum int64
	found := false
	for _, p := range table {
		if p.IsInt {
			sum += p.Int
			found = true
		}
	}
	if !found {
		return nil
	}
	return &sum
}

func displayInt(pdus []PDU, oid string) *int64 {
	if p, ok := firstByOID(pdus, oid); ok {
		return displayIntValue(p)
	}
	return nil
}

func displayIntValue(p PDU) *int64 {
	if p.IsInt {
		v := p.Int
		return &v
	}
	s := strings.TrimSpace(p.String())
	if s == "" {
		return nil
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return &v
	}
	return nil
}

const kmFunctionCounterCol = kmRoot + ".2.1.5"

func kmFunctionCounterOIDs() []string {
	oids := make([]string, 0, 8)
	for colorType := 1; colorType <= 4; colorType++ {
		for function := 1; function <= 2; function++ {
			oids = append(oids, fmt.Sprintf("%s.%d.%d", kmFunctionCounterCol, colorType, function))
		}
	}
	return oids
}

// ADR-0540
func kmFunctionCounters(pdus []PDU) (black, color *int64, colorAnswered bool) {
	for _, oid := range kmFunctionCounterOIDs() {
		isBlack := strings.HasPrefix(oid, kmFunctionCounterCol+".1.")
		if !isBlack && getInt(pdus, oid) != nil {
			colorAnswered = true
		}
		value := getCounter(pdus, oid)
		if value == nil {
			continue
		}
		if isBlack {
			black = sumPtrN(black, value)
		} else {
			color = sumPtrN(color, value)
		}
	}
	return black, color, colorAnswered
}

// ADR-0111 ADR-0540
func collectKonicaMinoltaCounters(sess Session) VendorCounters {
	total := kmRoot + ".1.1.0"
	scanScalar := kmRoot + ".1.5.0"
	scanCell := kmRoot + ".3.1.5.1"
	oids := append([]string{total, scanScalar, scanCell, kmFaxBoxPrintCell}, kmFunctionCounterOIDs()...)
	scalars, err := strictGet(sess, oids)
	if err != nil {
		return VendorCounters{}
	}
	black, color, _ := kmFunctionCounters(scalars)
	machineTotal := getInt(scalars, total)
	black = kmWithFaxBoxPrints(black, color, machineTotal, getCounter(scalars, kmFaxBoxPrintCell))
	scan, scanSource := getInt(scalars, scanScalar), "konica-minolta:scans"
	if scan == nil {
		scan, scanSource = getInt(scalars, scanCell), "konica-minolta:scan-fax-cell"
	}
	return VendorCounters{
		Total:                     machineTotal,
		Mono:                      black,
		Color:                     color,
		Scan:                      scan,
		ScanSource:                scanSource,
		TotalIncludesUnsplitPages: true,
	}
}

const kmFaxBoxPrintCell = kmRoot + ".3.1.7.1"

// ADR-0540
func kmWithFaxBoxPrints(black, color, total, faxBox *int64) *int64 {
	if black == nil || total == nil || faxBox == nil || *faxBox == 0 {
		return black
	}
	sum := *black
	if color != nil {
		sum += *color
	}
	if sum+*faxBox > *total {
		return black
	}
	withFax := *black + *faxBox
	return &withFax
}

// ADR-0111 ADR-0540
func collectXeroxCounters(sess Session) VendorCounters {
	colorOID := xeroxValueCol + ".1.20.33"
	monoOID := xeroxValueCol + ".1.20.34"
	totalOID := xeroxValueCol + ".1.20.1"
	scalars, err := strictGet(sess, []string{colorOID, monoOID, totalOID})
	if err != nil {
		return VendorCounters{}
	}
	labeledMono, labeledColor, labeledTotal, labeledScan := xeroxLabelResolve(sess)
	vc := VendorCounters{Scan: labeledScan}
	vc.setSplit(
		meter{value: getInt(scalars, monoOID)}.or(labeledMono),
		meter{value: getInt(scalars, colorOID)}.or(labeledColor),
	)
	vc.setTotal(meter{value: getInt(scalars, totalOID)}.or(labeledTotal))
	return vc
}

// ADR-0540
func xeroxLabelResolve(sess Session) (mono, color, total meter, scan *int64) {
	valueTable, valueErr := strictWalk(sess, xeroxValueCol)
	labelTable, labelErr := strictWalk(sess, xeroxLabelCol)
	if valueErr != nil || labelErr != nil {
		return meter{}, meter{}, meter{}, nil
	}
	values := indexBySuffix(xeroxValueCol, valueTable)
	labels := indexBySuffix(xeroxLabelCol, labelTable)
	var black, chromatic, whole labeledMeter
	for suffix, labelPDU := range labels {
		value := intValue(values[suffix])
		label := strings.ToLower(labelPDU.String())
		if isXeroxScanSendLabel(label) && xeroxRowType(suffix) == xeroxLifetimeRowType {
			scan = sumPtrN(scan, value)
			continue
		}
		if !strings.Contains(label, "impression") {
			continue
		}
		switch {
		case strings.Contains(label, "black"):
			black.add(xeroxImpressionRank(suffix, label, "black impressions"), value)
		case strings.Contains(label, "color") || strings.Contains(label, "colour"):
			chromatic.add(xeroxImpressionRank(suffix, label, "color impressions", "colour impressions"), value)
		case strings.Contains(label, "total"):
			whole.add(xeroxImpressionRank(suffix, label, "total impressions"), value)
		}
	}
	return black.selected(), chromatic.selected(), whole.selected(), scan
}

// ADR-0540
func isXeroxScanSendLabel(label string) bool {
	if strings.Contains(label, "fax") || strings.Contains(label, "receive") || strings.Contains(label, "marked") {
		return false
	}
	if !strings.Contains(label, "images sent") && !strings.Contains(label, "image transfers") {
		return false
	}
	return strings.Contains(label, "scan") || strings.Contains(label, "mail")
}

const (
	xeroxLifetimeRowType   = 20
	xeroxResettableRowType = 30
)

func xeroxRowType(suffix string) int64 {
	parts := strings.Split(suffix, ".")
	if len(parts) < 3 {
		return 0
	}
	t, err := strconv.ParseInt(parts[len(parts)-2], 10, 64)
	if err != nil {
		return 0
	}
	return t
}

// ADR-0111 ADR-0540
func collectLexmarkCounters(sess Session) VendorCounters {
	byType := walkByType(sess, lexmarkTypeCol, lexmarkValueCol)
	vc := VendorCounters{
		Print: byType[16].value,
		Copy:  byType[32].value,
		Scan:  sumWalk(sess, lexmarkScanCol),
	}
	vc.setSplit(
		byType[3].or(sumMeters(byType[17], byType[33], byType[49])),
		byType[4].or(sumMeters(byType[18], byType[34], byType[50])),
	)
	vc.setTotal(byType[2])
	return vc
}

// ADR-0111 ADR-0540
func collectSharpCounters(sess Session) VendorCounters {
	monoOID := sharpPageCounters + ".61"
	colorOID := sharpPageCounters + ".63"
	scalars, err := strictGet(sess, []string{monoOID, colorOID})
	if err != nil {
		return VendorCounters{}
	}
	mono := getInt(scalars, monoOID)
	color := getInt(scalars, colorOID)
	scan, scanSource := sharpScanByName(sess)
	return VendorCounters{Mono: mono, Color: color, Total: sumPtrN(mono, color), Scan: scan, ScanSource: scanSource}
}

// ADR-0540
func sharpScanByName(sess Session) (*int64, string) {
	nameTable, nameErr := strictWalk(sess, sharpNameCol)
	valueTable, valueErr := strictWalk(sess, sharpValueCol)
	if nameErr != nil || valueErr != nil {
		return nil, ""
	}
	names := indexBySuffix(sharpNameCol, nameTable)
	values := indexBySuffix(sharpValueCol, valueTable)
	var sendTotal labeledMeter
	var perColorSum *int64
	for suffix, namePDU := range names {
		value := intValue(values[suffix])
		name := strings.ToLower(namePDU.String())
		switch {
		case strings.Contains(name, "scan to") && strings.Contains(name, "mail"):
			rank := labelContains
			if normalizedLabel(name) == "scan to e-mail/ftp" {
				rank = labelExact
			}
			sendTotal.add(rank, value)
		case strings.Contains(name, "scanner count"):
			perColorSum = sumPtrN(perColorSum, value)
		}
	}
	if selected := sendTotal.selected(); selected.ambiguous || selected.value != nil {
		return selected.value, "sharp:send-total"
	}
	return perColorSum, "sharp:per-color"
}

const (
	okiEngineNameOID  = okiUnitRow + ".2.1"
	okiEngineCountOID = okiUnitRow + ".3.1"
	okiEngineUnitOID  = okiUnitRow + ".5.1"
)

// ADR-0540
func collectOKICounters(sess Session) VendorCounters {
	scalars, err := strictGet(sess, []string{okiEngineNameOID, okiEngineCountOID, okiEngineUnitOID})
	if err != nil {
		return VendorCounters{}
	}
	if !strings.EqualFold(strings.TrimSpace(getStr(scalars, okiEngineNameOID)), "Engine") ||
		!strings.EqualFold(strings.TrimSpace(getStr(scalars, okiEngineUnitOID)), "Impressions") {
		return VendorCounters{}
	}
	return VendorCounters{Total: nonNegativeCounter(displayInt(scalars, okiEngineCountOID))}
}

const (
	pantumEngineCounterOID = pantumRoot + ".1.1.3.12"
	pantumEngineMirrorOID  = pantumRoot + ".6.4.1"
)

// ADR-0111 ADR-0540
func collectPantumCounters(sess Session) VendorCounters {
	scalars, err := strictGet(sess, []string{pantumEngineCounterOID, pantumEngineMirrorOID})
	if err != nil {
		return VendorCounters{}
	}
	engine, mirror := getCounter(scalars, pantumEngineCounterOID), getCounter(scalars, pantumEngineMirrorOID)
	vc := VendorCounters{Total: firstPositive(engine, mirror)}
	modelOIDs := []string{pantumRoot + ".1.1.1.10", pantumRoot + ".6.1.1"}
	if identity, identityErr := strictGet(sess, append(append([]string(nil), pantumSerialOIDs...), modelOIDs...)); identityErr == nil {
		vc.Serial = firstScalarString(identity, pantumSerialOIDs)
		vc.Model = firstScalarString(identity, modelOIDs)
	}
	return vc
}

const (
	epsonMonoPagesOID  = "1.3.6.1.4.1.1248.1.2.2.27.1.1.3.1.1"
	epsonColorPagesOID = "1.3.6.1.4.1.1248.1.2.2.27.1.1.4.1.1"
)

// ADR-0540
func collectEpsonCounters(sess Session) VendorCounters {
	scalars, err := strictGet(sess, []string{
		epsonMonoPagesOID, epsonColorPagesOID, OIDPrtMarkerLifeCount, OIDPrtMarkerCounterUnit,
	})
	if err != nil {
		return VendorCounters{}
	}
	mono, color := getCounter32(scalars, epsonMonoPagesOID), getCounter32(scalars, epsonColorPagesOID)
	total := getCounter32(scalars, OIDPrtMarkerLifeCount)
	unit := getInt(scalars, OIDPrtMarkerCounterUnit)
	if mono == nil || color == nil || total == nil || unit == nil || SupplyUnitName(*unit) != CounterUnitImpressions ||
		*mono+*color != *total {
		return VendorCounters{}
	}
	return VendorCounters{Mono: mono, Color: color}
}
