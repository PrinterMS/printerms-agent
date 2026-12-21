package normalize

import (
	"regexp"
	"strings"
)

var firmwareLabel = regexp.MustCompile(`(?i)\b(?:firmware(?:\s+(?:version|revision))?|fw(?:\s+ver(?:sion)?)?|system\s+version)\s*[:=]?\s*([a-z0-9][a-z0-9._-]*)`)
var modelMetadata = regexp.MustCompile(`(?i)[\s,;/([]+(?:firmware\b|fw\b|version\b|ver\.|revision\b|rev\b|serial\b|s/n\b|built\b|jdi\b|rom\b)`)
var nonModelIdentity = regexp.MustCompile(`(?i)^(?:(?:firmware|version|revision|fw)\b|v?[0-9]+(?:\.[0-9]+)+(?:[-_a-z0-9.]*)$)`)
var modelSuffix = regexp.MustCompile(`\s+/\s+.*$`)
var slashVersion = regexp.MustCompile(`\s*/\s*[vV]?[0-9]+\.[0-9]+(?:\.[0-9]+)*.*$`)

func PrinterModel(description string) string {
	model := strings.TrimSpace(description)
	if nonModelIdentity.MatchString(model) {
		return ""
	}
	if index := modelMetadata.FindStringIndex(model); index != nil {
		model = model[:index[0]]
	}
	model = modelSuffix.ReplaceAllString(model, "")
	model = slashVersion.ReplaceAllString(model, "")
	if index := strings.IndexAny(model, "\r\n;"); index >= 0 {
		model = model[:index]
	}
	return strings.Trim(model, " \t,;/([])")
}

// ADR-0105
var modelVersion = regexp.MustCompile(`^[^/\s]+(?:\s+[^/\s]+)+\s+([0-9]+(?:\.[0-9]+)+)\s+/\s`)

// ADR-0105
func PrinterFirmware(descriptions ...string) string {
	for _, description := range descriptions {
		match := firmwareLabel.FindStringSubmatch(description)
		if len(match) == 2 && strings.ContainsAny(match[1], "0123456789") && len(match[1]) <= 256 {
			return match[1]
		}
	}
	for _, description := range descriptions {
		if match := modelVersion.FindStringSubmatch(strings.TrimSpace(description)); len(match) == 2 && len(match[1]) <= 256 {
			return match[1]
		}
	}
	return ""
}
