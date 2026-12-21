//go:build darwin || linux

package posixfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ADR-0103
var ErrUntrusted = errors.New("file failed ownership/mode/type validation")

// ADR-0103
func OpenNoFollow(path string, trusted func(os.FileInfo) bool) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !trusted(before) {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), ErrUntrusted)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	file := os.NewFile(uintptr(fd), path) //nolint:gosec // fd comes from a successful open
	opened, err := file.Stat()
	if err != nil || !trusted(opened) || !os.SameFile(before, opened) {
		_ = file.Close()
		return nil, fmt.Errorf("%s changed while it was opened: %w", filepath.Base(path), ErrUntrusted)
	}
	return file, nil
}

// ADR-0103
func ReadNoFollow(path string, maximum int, trusted func(os.FileInfo) bool) ([]byte, error) {
	file, err := OpenNoFollow(path, trusted)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maximum {
		return nil, fmt.Errorf("%s exceeds %d bytes", filepath.Base(path), maximum)
	}
	return raw, nil
}
