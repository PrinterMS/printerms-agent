//go:build !windows

package atomicfile

import (
	"fmt"
	"os"
	"path/filepath"
)

func CreatePrivateTemp(directory, prefix string) (*os.File, error) {
	return createTemporaryFile(directory, prefix, 0o600)
}

func createReadableTemporaryFile(directory, prefix string) (*os.File, error) {
	return createTemporaryFile(directory, prefix, 0o644)
}

func createTemporaryFile(directory, prefix string, mode os.FileMode) (*os.File, error) {
	file, err := os.CreateTemp(directory, prefix+"*") //nolint:gosec // random name in an operator-selected directory
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, err
	}
	return file, nil
}

func CreatePrivateExclusive(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // exclusive owner-only output
}

func CreatePrivateExclusiveReadable(path string) (*os.File, error) {
	return CreatePrivateExclusive(path)
}

func ValidatePrivate(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("private file mode is %v, want regular 0600", info.Mode())
	}
	return nil
}
