//go:build !windows

package config

import "errors"

const (
	tokenDPAPIReadable       = false
	tokenProtectionAvailable = false
)

// ADR-0082
func protectToken(string) ([]byte, error) {
	return nil, errors.New("device token protection is only available on Windows")
}

// ADR-0082
func unprotectToken([]byte) (string, error) {
	return "", errors.New("a DPAPI-protected device token can only be read on Windows")
}
