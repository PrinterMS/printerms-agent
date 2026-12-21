package normalize

import (
	"encoding/hex"
	"math/bits"
	"regexp"
	"strings"
)

const (
	LevelOther         = -1
	LevelUnknown       = -2
	LevelSomeRemaining = -3
	LevelRicohEmpty    = -100
)

const (
	UnitPercent     = 19
	UnitTenthsGrams = 13
	UnitImpressions = 7
	UnitSheets      = 8
)

const (
	StatusOK      = "ok"
	StatusLow     = "low"
	StatusSome    = "some"
	StatusOut     = "out"
	StatusUnknown = "unknown"
)

const lowThresholdPct = 10

type SupplyLevel struct {
	Pct    *int16
	Status string
}

// ADR-0105
func NormalizeSupplyLevel(level, maxCapacity, unit int) SupplyLevel {
	switch level {
	case LevelOther, LevelUnknown:
		return SupplyLevel{Status: StatusUnknown}
	case LevelSomeRemaining:
		return SupplyLevel{Status: StatusSome}
	case LevelRicohEmpty:
		return pctResult(0)
	}
	if level < 0 {
		return SupplyLevel{Status: StatusUnknown}
	}

	if unit == UnitPercent || maxCapacity == 100 {
		return NormalizeDirectPercentage(level)
	}
	if maxCapacity > 0 {
		if level > maxCapacity {
			return SupplyLevel{Status: StatusUnknown}
		}
		high, low := bits.Mul64(uint64(level), 100) //nolint:gosec // level is nonnegative above
		quotient, remainder := bits.Div64(high, low, uint64(maxCapacity))
		roundUpAt := uint64(maxCapacity)/2 + uint64(maxCapacity)%2
		if remainder >= roundUpAt {
			quotient++
		}
		if quotient > 100 {
			return SupplyLevel{Status: StatusUnknown}
		}
		return pctResult(int(quotient))
	}
	if level == 0 {
		return pctResult(0)
	}
	return SupplyLevel{Status: StatusSome}
}

// ADR-0105
func NormalizeDirectPercentage(level int) SupplyLevel {
	if level < 0 || level > 100 {
		return SupplyLevel{Status: StatusUnknown}
	}
	return pctResult(level)
}

func pctResult(p int) SupplyLevel {
	if p < 0 {
		p = 0
	}
	if p > 100 {
		p = 100
	}
	v := int16(p) //nolint:gosec // clamped to [0,100]
	return SupplyLevel{Pct: &v, Status: StatusFromPct(v)}
}

func StatusFromPct(pct int16) string {
	switch {
	case pct <= 0:
		return StatusOut
	case pct <= lowThresholdPct:
		return StatusLow
	default:
		return StatusOK
	}
}

var printerStatusNames = map[int]string{
	1: "other",
	2: "unknown",
	3: "idle",
	4: "printing",
	5: "warmup",
}

func PrinterStatusName(status int) string {
	if name, ok := printerStatusNames[status]; ok {
		return name
	}
	return "unknown"
}

// ADR-0105
var errorStateBits = []string{
	"lowPaper", "noPaper", "lowToner", "noToner", "doorOpen", "jammed", "offline", "serviceRequested",
	"inputTrayMissing", "outputTrayMissing", "markerSupplyMissing", "outputNearFull", "outputFull",
	"inputTrayEmpty", "overduePreventMaint",
}

// ADR-0105
func DecodeErrorState(raw []byte) []string {
	if decoded, ok := hexTextOctets(raw); ok {
		raw = decoded
	}
	var out []string
	for i, name := range errorStateBits {
		byteIdx := i / 8
		if byteIdx >= len(raw) {
			break
		}
		mask := byte(0x80) >> uint(i%8)
		if raw[byteIdx]&mask != 0 {
			out = append(out, name)
		}
	}
	return out
}

// ADR-0105
func hexTextOctets(raw []byte) ([]byte, bool) {
	text := string(raw)
	if !hexTextErrorState.MatchString(text) {
		return nil, false
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(text, " ", ""))
	if err != nil {
		return nil, false
	}
	return decoded, true
}

var hexTextErrorState = regexp.MustCompile(`^[0-9A-Fa-f]{2}( ?[0-9A-Fa-f]{2})+$`)
