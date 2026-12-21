package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
)

const (
	tokenProtectedPrefix = "dpapi:"
	tokenDPAPIV1Prefix   = "dpapi:v1:"
	// ADR-0088
	maxTokenFileBytes = 64 << 10
)

const (
	TokenStorageFile  = "file"
	TokenStorageDPAPI = "dpapi"
)

const tokenProtectionHoldName = "token-protection.hold"

const setupReadsProtectedTokenName = "setup-reads-protected-token"

// ADR-0088
var errTokenProtectionUnsupported = errors.New("device token uses an unsupported protection format")

func TokenDPAPIReadable() bool { return tokenDPAPIReadable }

func TokenProtectionAvailable() bool { return tokenProtectionAvailable }

// ADR-0088
func ReadTokenFile(path string) (string, error) {
	raw, err := atomicfile.ReadBounded(path, maxTokenFileBytes)
	if err != nil {
		return "", fmt.Errorf("read device token: %w", err)
	}
	return ParseTokenFile(raw)
}

// ADR-0088
func ParseTokenFile(raw []byte) (string, error) {
	content := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(content, tokenProtectedPrefix) {
		return content, nil
	}
	if !strings.HasPrefix(content, tokenDPAPIV1Prefix) {
		return "", errTokenProtectionUnsupported
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(content, tokenDPAPIV1Prefix))
	if err != nil {
		return "", errors.New("device token protection is not valid base64")
	}
	if len(blob) == 0 {
		return "", errors.New("device token protection blob is empty")
	}
	token, err := unprotectToken(blob)
	if err != nil {
		return "", fmt.Errorf("unprotect device token: %w", err)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("unprotected device token is empty")
	}
	return token, nil
}

// ADR-0088
func WriteTokenFile(path, token string) error {
	return atomicfile.WritePrivate(path, []byte(token))
}

// ADR-0088
func WriteProtectedTokenFile(path, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("refusing to write an empty device token")
	}
	if !tokenProtectionAvailable {
		return WriteTokenFile(path, token)
	}
	blob, err := protectToken(token)
	if err != nil {
		return fmt.Errorf("protect device token: %w", err)
	}
	return atomicfile.WritePrivate(path, []byte(tokenDPAPIV1Prefix+base64.StdEncoding.EncodeToString(blob)))
}

func TokenFileStorage(path string) string {
	raw, err := atomicfile.ReadBounded(path, maxTokenFileBytes)
	if err != nil {
		return TokenStorageFile
	}
	if strings.HasPrefix(strings.TrimSpace(string(raw)), tokenDPAPIV1Prefix) {
		return TokenStorageDPAPI
	}
	return TokenStorageFile
}

func TokenProtectionHoldPath(dataDir string) string {
	return filepath.Join(dataDir, tokenProtectionHoldName)
}

// ADR-0082
func HoldTokenProtection(dataDir string) error {
	return atomicfile.WritePrivate(TokenProtectionHoldPath(dataDir), []byte("windows-setup-upgrade\n"))
}

// ADR-0082
func ReleaseTokenProtectionHold(dataDir string) error {
	if err := os.Remove(TokenProtectionHoldPath(dataDir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ADR-0082 ADR-0088
func TokenProtectionHeld(dataDir string) bool {
	_, err := os.Lstat(TokenProtectionHoldPath(dataDir))
	return !errors.Is(err, fs.ErrNotExist)
}

func SetupReadsProtectedTokenPath(installDir string) string {
	return filepath.Join(installDir, setupReadsProtectedTokenName)
}

func MarkSetupReadsProtectedToken(installDir string) error {
	return atomicfile.WritePrivate(SetupReadsProtectedTokenPath(installDir), []byte(tokenDPAPIV1Prefix+"\n"))
}

// ADR-0088
func SetupReadsProtectedToken(installDir string) bool {
	if strings.TrimSpace(installDir) == "" {
		return false
	}
	info, err := os.Lstat(SetupReadsProtectedTokenPath(installDir))
	return err == nil && info.Mode().IsRegular()
}
