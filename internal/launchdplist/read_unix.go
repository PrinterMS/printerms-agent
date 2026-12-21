//go:build linux || darwin

package launchdplist

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// ADR-0103
func ReadTrusted(path string, trustedOwner uint32) (Job, error) {
	directory, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return Job{}, fmt.Errorf("inspect launchd property list directory: %w", err)
	}
	if err := checkOwned(directory, trustedOwner, true); err != nil {
		return Job{}, fmt.Errorf("launchd property list directory: %w", err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		return Job{}, fmt.Errorf("inspect launchd property list: %w", err)
	}
	if err := checkOwned(before, trustedOwner, false); err != nil {
		return Job{}, fmt.Errorf("launchd property list: %w", err)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // validated root-owned plist
	if err != nil {
		return Job{}, fmt.Errorf("open launchd property list: %w", err)
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return Job{}, fmt.Errorf("inspect opened launchd property list: %w", err)
	}
	if err := checkOwned(opened, trustedOwner, false); err != nil || !os.SameFile(before, opened) {
		return Job{}, errors.New("launchd property list changed while it was opened")
	}
	raw, err := io.ReadAll(io.LimitReader(file, MaxBytes+1))
	if err != nil {
		return Job{}, fmt.Errorf("read launchd property list: %w", err)
	}
	return Parse(raw)
}

func checkOwned(info os.FileInfo, owner uint32, directory bool) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("owner is unavailable")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("is a symlink")
	}
	if directory && !info.IsDir() {
		return errors.New("is not a directory")
	}
	if !directory && !info.Mode().IsRegular() {
		return errors.New("is not a regular file")
	}
	if !directory && info.Size() > MaxBytes {
		return fmt.Errorf("exceeds %d bytes", MaxBytes)
	}
	if stat.Uid != owner {
		return fmt.Errorf("is owned by UID %d, want %d", stat.Uid, owner)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("is writable by its group or by everyone")
	}
	return nil
}

// ADR-0103
func LookupUID(name string) (uint32, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("account %s has the non-numeric UID %q", name, account.Uid)
	}
	return uint32(uid), nil
}
