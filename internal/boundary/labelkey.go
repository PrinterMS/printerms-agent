package boundary

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
)

const (
	LabelKeyFile  = "evidence-label.key"
	LabelKeyBytes = 32
)

// ADR-0646
func LoadOrCreateLabelKey(dataDir string) ([]byte, error) {
	key, err := LoadLabelKey(dataDir)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errLabelKeySize) {
		return nil, err
	}
	path := filepath.Join(dataDir, LabelKeyFile)
	key = make([]byte, LabelKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate label key: %w", err)
	}
	if err := atomicfile.WritePrivate(path, key); err != nil {
		return nil, fmt.Errorf("write label key: %w", err)
	}
	return key, nil
}

var errLabelKeySize = errors.New("label key has the wrong size")

// ADR-0736
func LoadLabelKey(dataDir string) ([]byte, error) {
	key, err := atomicfile.ReadBounded(filepath.Join(dataDir, LabelKeyFile), 2*LabelKeyBytes)
	switch {
	case err != nil:
		return nil, fmt.Errorf("read label key: %w", err)
	case len(key) != LabelKeyBytes:
		return nil, errLabelKeySize
	}
	return key, nil
}
