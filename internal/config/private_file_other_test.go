//go:build !windows

package config

import (
	"os"
	"testing"
)

func assertPrivateFilePermissions(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private file permissions = %o, want 600", info.Mode().Perm())
	}
}
