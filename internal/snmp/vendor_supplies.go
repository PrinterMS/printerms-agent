package snmp

import (
	"errors"
	"fmt"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/normalize"
	"github.com/PrinterMS/printerms-agent/internal/tonerset"
)

const (
	ricohTonerRoot    = "1.3.6.1.4.1.367.3.2.1.2.24.1.1"
	brInfoMaintenance = "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.8.0"
	okiTonerCol       = "1.3.6.1.4.1.2001.1.1.1.1.100.3.1.1.3"
	okiTonerNameCol   = "1.3.6.1.4.1.2001.1.1.1.1.100.3.1.1.2"
	pantumTonerOID    = "1.3.6.1.4.1.40093.1.1.3.13.2"
	pantumDrumOID     = "1.3.6.1.4.1.40093.8.1.4"
)

type SupplyCollectionSource int

const (
	SupplySourceStandard SupplyCollectionSource = iota
	SupplySourceVendor
	SupplySourceStandardFallback
)

type DeviceColorMode int

const (
	DeviceColorModeUnknown DeviceColorMode = iota
	DeviceColorModeMonochromeCertified
	DeviceColorModeColorCertified
	deviceColorModeConflict
)

type tonerSnapshotShape int

const (
	tonerSnapshotInvalid tonerSnapshotShape = iota
	tonerSnapshotBlackOnly
	tonerSnapshotKCMY
)

func CollectSuppliesFor(sess Session, manufacturer string) ([]Supply, error) {
	supplies, _, err := CollectSuppliesWithDefinitionsAndColorMode(
		sess, manufacturer, "builtin:auto", nil, nil, DeviceColorModeUnknown,
	)
	return supplies, err
}

// ADR-0118
func CollectSuppliesWithDefinitionsAndColorMode(
	sess Session,
	manufacturer, strategy string,
	scalarDefinitions []modeldefs.ScalarTonerDefinition,
	indexedDefinition *modeldefs.IndexedTonerDefinition,
	colorMode DeviceColorMode,
) ([]Supply, SupplyCollectionSource, error) {
	sess = memoizeWalks(sess)
	if strategy == "" || strategy == "builtin:auto" {
		strategy = defaultTonerStrategy(manufacturer)
	}
	observed := collectDeviceColorMode(sess)
	vendorColorProof := false
	if strategy == "builtin:konica-minolta" {
		if counted := kmCounterColorMode(sess); counted != DeviceColorModeUnknown {
			observed, vendorColorProof = counted, true
		}
	}
	colorMode = reconcileDeviceColorMode(colorMode, observed)
	vendorAttempted := strategy != "builtin:standard" && strategy != "builtin:konica-minolta"
	var builtin []Supply
	switch strategy {
	case "builtin:konica-minolta":
	case "builtin:ricoh":
		builtin = collectRicohSupplies(sess)
	case "builtin:brother":
		builtin = collectBrotherSupplies(sess)
	case "builtin:oki":
		if standard, standardErr := CollectSupplies(sess); standardErr != nil || !hasTonerLevel(standard) {
			builtin = collectOKISupplies(sess)
		}
	case "builtin:pantum":
		builtin = collectPantumSupplies(sess)
	case modeldefs.TonerStrategyScalarV1, modeldefs.TonerStrategyScalarV2:
		if s, complete := collectScalarToners(sess, scalarDefinitions); complete && completeDefinedTonerSnapshot(s, colorMode) {
			return s, SupplySourceVendor, nil
		}
	case modeldefs.TonerStrategyIndexedV1:
		if s, complete := collectIndexedToners(sess, indexedDefinition); complete && completeDefinedTonerSnapshot(s, colorMode) {
			return s, SupplySourceVendor, nil
		}
	case "builtin:standard", "":
		vendorAttempted = false
	default:
		return nil, SupplySourceStandard, fmt.Errorf("unsupported supply strategy %q", strategy)
	}
	if completeBuiltinTonerSnapshot(builtin, colorMode) {
		return builtin, SupplySourceVendor, nil
	}
	supplies, err := CollectSupplies(sess)
	if err == nil && colorMode == DeviceColorModeUnknown &&
		privateTonerSnapshotShape(builtin) == tonerSnapshotBlackOnly &&
		canonicalTonerColorShape(supplies) == tonerSnapshotBlackOnly {
		return builtin, SupplySourceVendor, nil
	}
	if err == nil && colorMode == DeviceColorModeMonochromeCertified {
		if vendorColorProof {
			supplies = dropChromaticTonerRows(supplies)
		}
		supplies = labelSoleMonochromeToner(supplies)
	}
	if err == nil && !standardTonerSnapshotCompatible(supplies, colorMode) {
		err = fmt.Errorf("%w: %s", ErrTonerColorContradiction, describeTonerRows(supplies))
		supplies = nil
	}
	if vendorAttempted {
		return supplies, SupplySourceStandardFallback, err
	}
	return supplies, SupplySourceStandard, err
}

// ADR-0118
var ErrTonerColorContradiction = errors.New("standard toner snapshot contradicts certified device color capability")

// ADR-0118
func kmCounterColorMode(sess Session) DeviceColorMode {
	pdus, err := strictGet(sess, kmFunctionCounterOIDs())
	if err != nil {
		return DeviceColorModeUnknown
	}
	black, color, colorAnswered := kmFunctionCounters(pdus)
	switch {
	case color != nil && *color > 0:
		return DeviceColorModeColorCertified
	case black != nil && !colorAnswered:
		return DeviceColorModeMonochromeCertified
	default:
		return DeviceColorModeUnknown
	}
}

// ADR-0118
func dropChromaticTonerRows(supplies []Supply) []Supply {
	kept := make([]Supply, 0, len(supplies))
	for i := range supplies {
		if supplies[i].Class == "toner" {
			switch strings.ToLower(strings.TrimSpace(supplies[i].Color)) {
			case "cyan", "magenta", "yellow":
				continue
			}
		}
		kept = append(kept, supplies[i])
	}
	return kept
}

// ADR-0118
func labelSoleMonochromeToner(supplies []Supply) []Supply {
	sole := -1
	for i := range supplies {
		if supplies[i].Class != "toner" {
			continue
		}
		if sole != -1 {
			return supplies
		}
		sole = i
	}
	if sole == -1 || strings.TrimSpace(supplies[sole].Color) != "" {
		return supplies
	}
	labeled := append([]Supply(nil), supplies...)
	labeled[sole].Color = "Black"
	return labeled
}

func describeTonerRows(supplies []Supply) string {
	rows := make([]string, 0, len(supplies))
	for i := range supplies {
		if supplies[i].Class == "toner" {
			rows = append(rows, fmt.Sprintf("%q=%q", supplies[i].Description, supplies[i].Color))
		}
	}
	if len(rows) == 0 {
		return "no toner rows"
	}
	return "toner rows " + strings.Join(rows, ", ")
}

func completeBuiltinTonerSnapshot(supplies []Supply, colorMode DeviceColorMode) bool {
	shape := privateTonerSnapshotShape(supplies)
	return (shape == tonerSnapshotKCMY && colorMode != DeviceColorModeMonochromeCertified && colorMode != deviceColorModeConflict) ||
		(shape == tonerSnapshotBlackOnly && colorMode == DeviceColorModeMonochromeCertified)
}

func completeDefinedTonerSnapshot(supplies []Supply, colorMode DeviceColorMode) bool {
	shape := privateTonerSnapshotShape(supplies)
	return (shape == tonerSnapshotBlackOnly && colorMode != DeviceColorModeColorCertified && colorMode != deviceColorModeConflict) ||
		(shape == tonerSnapshotKCMY && colorMode != DeviceColorModeMonochromeCertified && colorMode != deviceColorModeConflict)
}

func privateTonerSnapshotShape(supplies []Supply) tonerSnapshotShape {
	for i := range supplies {
		if supplies[i].Class == "toner" && supplies[i].Pct == nil && !definiteSupplyStatus(supplies[i].Status) {
			return tonerSnapshotInvalid
		}
	}
	return canonicalTonerColorShape(supplies)
}

func hasTonerLevel(supplies []Supply) bool {
	for i := range supplies {
		if supplies[i].Class == "toner" && (supplies[i].Pct != nil || definiteSupplyStatus(supplies[i].Status)) {
			return true
		}
	}
	return false
}

func definiteSupplyStatus(status string) bool {
	switch status {
	case normalize.StatusLow, normalize.StatusOut, normalize.StatusSome:
		return true
	default:
		return false
	}
}

func canonicalTonerColorShape(supplies []Supply) tonerSnapshotShape {
	var set tonerset.Set
	seen := map[string]struct{}{}
	for i := range supplies {
		if supplies[i].Class != "toner" {
			continue
		}
		color := tonerset.CanonicalName(supplies[i].Color)
		if color == "" {
			return tonerSnapshotInvalid
		}
		if _, duplicate := seen[color]; duplicate {
			return tonerSnapshotInvalid
		}
		seen[color] = struct{}{}
		set.Add(color)
	}
	switch {
	case set.BlackOnly():
		return tonerSnapshotBlackOnly
	case set.KCMY():
		return tonerSnapshotKCMY
	default:
		return tonerSnapshotInvalid
	}
}

func standardTonerSnapshotCompatible(supplies []Supply, colorMode DeviceColorMode) bool {
	shape := canonicalTonerColorShape(supplies)
	switch colorMode {
	case DeviceColorModeUnknown:
		return true
	case DeviceColorModeMonochromeCertified:
		return shape == tonerSnapshotBlackOnly
	case DeviceColorModeColorCertified:
		return shape == tonerSnapshotKCMY
	default:
		return false
	}
}

func reconcileDeviceColorMode(configured, observed DeviceColorMode) DeviceColorMode {
	if configured == DeviceColorModeUnknown {
		return observed
	}
	if observed == DeviceColorModeUnknown || configured == observed {
		return configured
	}
	return deviceColorModeConflict
}

func collectMarkerColorMode(sess Session) DeviceColorMode {
	processPDUs, processErr := strictWalk(sess, OIDPrtMarkerProcessColors)
	spotPDUs, spotErr := strictWalk(sess, OIDPrtMarkerSpotColors)
	if processErr != nil || spotErr != nil || len(processPDUs) == 0 || len(spotPDUs) == 0 {
		return DeviceColorModeUnknown
	}
	processRows := indexBySuffix(OIDPrtMarkerProcessColors, processPDUs)
	spotRows := indexBySuffix(OIDPrtMarkerSpotColors, spotPDUs)
	if len(processRows) == 0 || len(processRows) != len(spotRows) {
		return DeviceColorModeUnknown
	}
	allMonochrome := true
	for suffix, process := range processRows {
		spot, exists := spotRows[suffix]
		if !exists || !process.IsInt || !spot.IsInt || process.Int < 0 || spot.Int < 0 ||
			(process.Int == 0 && spot.Int == 0) {
			allMonochrome = false
			continue
		}
		if process.Int > 1 || spot.Int > 0 {
			return DeviceColorModeColorCertified
		}
		if process.Int != 1 {
			allMonochrome = false
		}
	}
	if allMonochrome {
		return DeviceColorModeMonochromeCertified
	}
	return DeviceColorModeUnknown
}

func ProvenMonochromeEngine(sess Session) bool {
	return collectDeviceColorMode(sess) == DeviceColorModeMonochromeCertified
}

// ADR-0118
func collectDeviceColorMode(sess Session) DeviceColorMode {
	marker := collectMarkerColorMode(sess)
	colorant := colorantTableColorMode(sess)
	if marker == DeviceColorModeUnknown || colorant == DeviceColorModeUnknown || marker == colorant {
		return marker
	}
	return DeviceColorModeUnknown
}

// ADR-0118
func colorantTableColorMode(sess Session) DeviceColorMode {
	colorants := colorantMap(sess)
	if len(colorants) == 0 {
		return DeviceColorModeUnknown
	}
	black, chromatic := 0, 0
	for _, value := range colorants {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "other":
		case "black", "black ink", "black toner":
			black++
		case "cyan", "magenta", "yellow", "cyan ink", "magenta ink", "yellow ink",
			"cyan toner", "magenta toner", "yellow toner":
			chromatic++
		default:
			return DeviceColorModeUnknown
		}
	}
	switch {
	case chromatic > 0:
		return DeviceColorModeColorCertified
	case black == 1:
		return DeviceColorModeMonochromeCertified
	default:
		return DeviceColorModeUnknown
	}
}

func defaultTonerStrategy(manufacturer string) string {
	switch manufacturer {
	case "Ricoh":
		return "builtin:ricoh"
	case "Brother":
		return "builtin:brother"
	case "OKI":
		return "builtin:oki"
	case "Pantum":
		return "builtin:pantum"
	case "Konica Minolta", "Konica", "Minolta":
		return "builtin:konica-minolta"
	default:
		return "builtin:standard"
	}
}

func pctSupply(name, class, color string, pct int) Supply {
	norm := normalize.NormalizeDirectPercentage(pct)
	s := Supply{Description: name, Class: class, Color: color, Pct: norm.Pct, Status: norm.Status, Unit: "percent"}
	if pct >= 0 {
		v := int64(pct)
		s.LevelRaw = &v
	}
	return s
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return strings.TrimSpace(s)
}

// ADR-0118
func collectRicohSupplies(sess Session) []Supply {
	levelCol := ricohTonerRoot + ".5"
	nameCol := ricohTonerRoot + ".2"
	levelTable, levelErr := strictWalk(sess, levelCol)
	nameTable, nameErr := strictWalk(sess, nameCol)
	if levelErr != nil || nameErr != nil {
		return nil
	}
	levels := indexBySuffix(levelCol, levelTable)
	names := indexBySuffix(nameCol, nameTable)
	var out []Supply
	for _, suffix := range sortedSuffixes(levels) {
		levelPDU := levels[suffix]
		if !levelPDU.IsInt {
			continue
		}
		name := strings.TrimSpace(decodeLegacyText(names[suffix].String()))
		color := colorFromDescription(name)
		if color == "" {
			color = ricohTonerColor(suffix)
		}
		out = append(out, ricohTonerSupply(orDefault(name, orDefault(color, "Toner")+" Toner"), color, levelPDU.Int))
	}
	return out
}

const (
	ricohTonerNearEnd       = -100
	ricohTonerSomeRemaining = -3
)

// ADR-0118
func ricohTonerSupply(name, color string, level int64) Supply {
	status := ""
	switch level {
	case ricohTonerNearEnd:
		status = normalize.StatusLow
	case ricohTonerSomeRemaining:
		status = normalize.StatusSome
	default:
		return pctSupply(name, "toner", color, int(level))
	}
	return Supply{Description: name, Class: "toner", Color: color, Status: status, Unit: "percent"}
}

func ricohTonerColor(slot string) string {
	switch slot {
	case "1":
		return "Black"
	case "2":
		return "Cyan"
	case "3":
		return "Magenta"
	case "4":
		return "Yellow"
	default:
		return ""
	}
}

// ADR-0118
func collectBrotherSupplies(sess Session) []Supply {
	pdus, err := strictGet(sess, []string{brInfoMaintenance})
	if err != nil {
		return nil
	}
	raw := getBytes(pdus, brInfoMaintenance)
	if len(raw) == 0 {
		return nil
	}
	items := parseBrotherTLV(raw)
	var out []Supply
	for _, toner := range []struct {
		id    byte
		color string
	}{{0x81, "Black"}, {0x82, "Cyan"}, {0x83, "Magenta"}, {0x84, "Yellow"}} {
		if v, ok := items[toner.id]; ok {
			out = append(out, pctSupply(toner.color+" Toner", "toner", toner.color, int(v)))
		}
	}
	for _, part := range []struct {
		id          byte
		name, class string
	}{{0x41, "Drum", "drum"}, {0x69, "Belt", "drum"}, {0x6A, "Fuser/Laser unit A", "fuser"}, {0x6B, "Fuser/Laser unit B", "fuser"}} {
		if v, ok := items[part.id]; ok {
			out = append(out, pctSupply(part.name, part.class, "", int(v/100)))
		}
	}
	return out
}

// ADR-0118
func collectOKISupplies(sess Session) []Supply {
	levels, err := strictWalk(sess, okiTonerCol)
	if err != nil {
		return nil
	}
	names, err := strictWalk(sess, okiTonerNameCol)
	if err != nil {
		return nil
	}
	nameOf := indexBySuffix(okiTonerNameCol, names)
	levelRows := indexBySuffix(okiTonerCol, levels)
	colors := map[string]string{"BLACK": "Black", "CYAN": "Cyan", "MAGENTA": "Magenta", "YELLOW": "Yellow"}
	var out []Supply
	for _, suffix := range sortedSuffixes(levelRows) {
		level := displayIntValue(levelRows[suffix])
		color := colors[strings.ToUpper(strings.TrimSpace(nameOf[suffix].String()))]
		if level == nil || color == "" {
			continue
		}
		out = append(out, pctSupply(color+" Toner", "toner", color, int(*level)))
	}
	return out
}

// ADR-0118
func collectPantumSupplies(sess Session) []Supply {
	scalars, err := strictGet(sess, []string{pantumTonerOID, pantumDrumOID})
	if err != nil {
		return nil
	}
	var out []Supply
	if v := getInt(scalars, pantumTonerOID); v != nil {
		out = append(out, pctSupply("Black Toner", "toner", "Black", int(*v)))
	}
	if v := getInt(scalars, pantumDrumOID); v != nil {
		out = append(out, pctSupply("Drum", "drum", "", int(*v)))
	}
	return out
}
