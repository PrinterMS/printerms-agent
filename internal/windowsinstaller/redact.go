package windowsinstaller

import (
	"errors"
	"regexp"
	"strings"
)

var bearerSecretPattern = regexp.MustCompile(`dca_(?:install|invite|device|live)_[A-Za-z0-9_-]{8,}`)

func RedactSecrets(value string) string {
	return bearerSecretPattern.ReplaceAllStringFunc(value, func(secret string) string {
		separator := strings.LastIndex(secret[:min(len(secret), 24)], "_")
		if separator < 0 {
			return "[REDACTED]"
		}
		return secret[:separator+1] + "[REDACTED]"
	})
}

func diagnosticErrorString(err error) string {
	if err == nil {
		return ""
	}
	parts := []string{err.Error()}
	var multi interface{ Unwrap() []error }
	if errors.As(err, &multi) {
		for _, child := range multi.Unwrap() {
			parts = append(parts, diagnosticErrorString(child))
		}
		return strings.Join(parts, " | cause: ")
	}
	if cause := errors.Unwrap(err); cause != nil {
		parts = append(parts, diagnosticErrorString(cause))
	}
	return strings.Join(parts, " | cause: ")
}
