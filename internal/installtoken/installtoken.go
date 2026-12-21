package installtoken

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const Length = 26

const FileName = "install-token"

var fileNamePattern = regexp.MustCompile(`(?i)^printerms-agent(?:-setup)?-([a-z2-7]{26})(?:\s*\(\d{1,3}\)|[-_]\d{1,3})?\.(exe|pkg)$`)

func Normalize(value string) string { return strings.ToUpper(strings.TrimSpace(value)) }

func Valid(value string) bool {
	if len(value) != Length {
		return false
	}
	for _, character := range value {
		if (character < 'A' || character > 'Z') && (character < '2' || character > '7') {
			return false
		}
	}
	return true
}

// ADR-0140
func Parse(value string) (string, error) {
	token := Normalize(value)
	if !Valid(token) {
		return "", errors.New("install token must be 26 characters (A-Z, 2-7)")
	}
	return token, nil
}

// ADR-0140
func FromInstallerFileName(path string) string {
	base := filepath.Base(strings.ReplaceAll(path, `\`, "/"))
	match := fileNamePattern.FindStringSubmatch(strings.TrimSpace(base))
	if match == nil {
		return ""
	}
	return Normalize(match[1])
}

// ADR-0140
func Hint(token string) string {
	if len(token) < 4 {
		return ""
	}
	return "…" + token[len(token)-4:]
}

func Path(dataDir string) string { return filepath.Join(dataDir, FileName) }

// ADR-0140
func Read(dataDir string) (string, error) {
	raw, err := os.ReadFile(Path(dataDir)) //nolint:gosec // path derived from the agent data directory
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read install token: %w", err)
	}
	token, err := Parse(string(raw))
	if err != nil {
		return "", fmt.Errorf("install token file: %w", err)
	}
	return token, nil
}

func Remove(dataDir string) error {
	if err := os.Remove(Path(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove install token: %w", err)
	}
	return nil
}
