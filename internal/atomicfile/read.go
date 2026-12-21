package atomicfile

import (
	"fmt"
	"io"
	"os"
)

func ReadBounded(path string, maxBytes int64) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("state file path is empty")
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("state file byte limit must be positive")
	}
	file, err := os.Open(path) //nolint:gosec // caller supplies a fixed state path, never request input
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read state file: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("state file exceeds %d bytes", maxBytes)
	}
	return raw, nil
}
