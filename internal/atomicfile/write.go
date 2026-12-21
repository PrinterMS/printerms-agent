package atomicfile

import (
	"fmt"
	"os"
	"path/filepath"
)

func WritePrivate(path string, data []byte) error {
	return write(path, data, 0o700, CreatePrivateTemp)
}

// ADR-0096
func WriteReadable(path string, data []byte) error {
	return write(path, data, 0o755, createReadableTemporaryFile)
}

func write(path string, data []byte, directoryMode os.FileMode, createTemporary func(directory, prefix string) (*os.File, error)) error {
	if path == "" {
		return fmt.Errorf("atomic file path is empty")
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, directoryMode); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	file, err := createTemporary(directory, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return fmt.Errorf("create temporary state file: %w", err)
	}
	temporaryPath := file.Name()
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			_ = os.Remove(temporaryPath)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write temporary state file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync temporary state file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary state file: %w", err)
	}
	if err := replaceFile(temporaryPath, path); err != nil {
		return fmt.Errorf("replace state file: %w", err)
	}
	remove = false
	if err := syncDirectory(directory); err != nil {
		return fmt.Errorf("sync state directory: %w", err)
	}
	return nil
}
