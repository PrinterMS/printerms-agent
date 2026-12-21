package deviceauth

import "strings"

// ADR-0099
const maskedCodeTail = "**-****"

// ADR-0099
func MaskCode(code string) string {
	runes := []rune(strings.TrimSpace(code))
	switch {
	case len(runes) == 0:
		return ""
	case len(runes) < 4:
		return "**" + maskedCodeTail
	default:
		return string(runes[:2]) + maskedCodeTail
	}
}
