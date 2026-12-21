//go:build darwin || linux

package posixfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func privateRegularFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm() == 0o600
}

func TestReadNoFollowReadsAValidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(path, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadNoFollow(path, 2, privateRegularFile)
	if err != nil || string(raw) != "ok" {
		t.Fatalf("ReadNoFollow = %q, %v", raw, err)
	}
}

func TestReadNoFollowRejectsOversizedSymlinkFIFOAndUntrusted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	if err := os.WriteFile(path, []byte("toolong"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadNoFollow(path, 3, privateRegularFile); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized file: err = %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadNoFollow(link, 64, func(os.FileInfo) bool { return true }); err == nil {
		t.Fatal("symlink was followed")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadNoFollow(fifo, 64, privateRegularFile); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("fifo: err = %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadNoFollow(path, 64, privateRegularFile); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("wrong mode: err = %v", err)
	}
}
