package evidence

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
)

var (
	ippMemberPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	ippKeywordPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	ippColorPattern   = regexp.MustCompile(`^(#[0-9A-Fa-f]{6}){1,2}$`)
)

var ippIdentityAttributes = []string{
	"printer-serial-number", "printer-device-id", "printer-make-and-model",
	"printer-firmware-string-version", "printer-firmware-name", "printer-uuid",
}

var ippRowLabels = []string{"marker-names"}

var ippKeywordAttributes = []string{"marker-types", "marker-colors"}

// ADR-0648
var ippStateReasons = []string{
	"none", "other", "media-needed", "media-jam", "moving-to-paused", "paused", "shutdown",
	"connecting-to-device", "timed-out", "stopping", "stopped-partly", "toner-low", "toner-empty",
	"spool-area-full", "cover-open", "interlock-open", "door-open", "input-tray-missing", "media-low",
	"media-empty", "output-tray-missing", "output-area-almost-full", "output-area-full",
	"marker-supply-low", "marker-supply-empty", "marker-supply-missing", "marker-waste-almost-full",
	"marker-waste-full", "marker-waste-missing", "fuser-over-temp", "fuser-under-temp", "opc-near-eol",
	"opc-life-over", "developer-low", "developer-empty", "interpreter-resource-unavailable",
	"cleaner-life-almost-over", "cleaner-life-over", "fuser-life-almost-over", "fuser-life-over",
	"imprinter-life-almost-over", "toner-missing", "ink-low", "ink-empty", "ink-missing",
	"input-media-supply-low", "input-media-supply-empty", "input-tray-feed-error", "media-path-media-jam",
	"output-media-tray-full", "printer-restarted", "printer-shutdown", "deactivated", "offline",
	"power-down", "power-up", "service-call", "identify-printer-requested", "transfer-life-almost-over",
	"transfer-life-over", "drum-life-almost-over", "drum-life-over", "staple-low", "staple-empty",
	"punch-waste-full", "wrapper-full",
}

var reasonSeverities = []string{"-report", "-warning", "-error"}

// ADR-0648
func IPPValues(attributes []printeripp.EvidenceAttribute, labeler boundary.Labeler) []IPPValue {
	var out []IPPValue
	for _, attribute := range attributes {
		if len(out) >= MaxIPPValues {
			break
		}
		indexed := len(attribute.Values) > 1 || slices.Contains(ippRowLabels, attribute.Name) ||
			strings.HasPrefix(attribute.Name, "marker-")
		for i, value := range attribute.Values {
			if i > 999 {
				break
			}
			name := attribute.Name
			if indexed {
				name += "[" + strconv.Itoa(i) + "]"
			}
			out = appendIPPValue(out, attribute.Name, name, value, labeler, 0)
		}
	}
	if len(out) > MaxIPPValues {
		out = out[:MaxIPPValues]
	}
	return out
}

func appendIPPValue(out []IPPValue, attribute, name string, value printeripp.EvidenceValue, labeler boundary.Labeler, depth int) []IPPValue {
	switch {
	case value.Members != nil:
		if depth >= 3 {
			return out
		}
		for _, member := range value.Members {
			if !ippMemberPattern.MatchString(member.Name) || len(member.Values) != 1 {
				continue
			}
			out = appendIPPValue(out, attribute, name+"."+member.Name, member.Values[0], labeler, depth+1)
		}
		return out
	case value.Int != nil:
		if *value.Int < math.MinInt32 || *value.Int > math.MaxInt32 {
			return out
		}
		n := *value.Int
		return append(out, IPPValue{Name: name, Int: &n})
	case value.Text != nil && depth == 0:
		if text, ok := ippText(attribute, *value.Text, value.Keyword, labeler); ok {
			return append(out, IPPValue{Name: name, Str: &text})
		}
	}
	return out
}

// ADR-0648
func ippText(attribute, raw string, keyword bool, labeler boundary.Labeler) (string, bool) {
	text := strings.TrimSpace(raw)
	switch {
	case text == "" || !printable(text):
		return "", false
	case slices.Contains(ippIdentityAttributes, attribute):
		limit := MaxIdentityBytes
		if attribute == "printer-device-id" {
			limit, text = MaxDeviceIDBytes, ReduceDeviceID(text)
		}
		if text == "" || boundary.TextAddress(text) {
			return "", false
		}
		return truncate(text, limit), true
	case attribute == "printer-state-reasons":
		return text, keyword && knownStateReason(text)
	case attribute == "marker-colors":
		return text, ippColorPattern.MatchString(text) || (keyword && ippKeywordPattern.MatchString(text))
	case slices.Contains(ippKeywordAttributes, attribute):
		return text, keyword && ippKeywordPattern.MatchString(text)
	case slices.Contains(ippRowLabels, attribute):
		label, ok := labeler.Label(text)
		if !ok || label.Clear == nil {
			return "", false
		}
		return *label.Clear, true
	}
	return "", false
}

func knownStateReason(keyword string) bool {
	base := keyword
	for _, suffix := range reasonSeverities {
		if trimmed, ok := strings.CutSuffix(keyword, suffix); ok {
			base = trimmed
			break
		}
	}
	return slices.Contains(ippStateReasons, base)
}
