//go:build !windows

package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteReadableReplacesFileReadableByEveryone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public", "status.json")
	if err := WriteReadable(path, []byte("first")); err != nil {
		t.Fatalf("first WriteReadable() error = %v", err)
	}
	if err := WriteReadable(path, []byte("second")); err != nil {
		t.Fatalf("replacement WriteReadable() error = %v", err)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // test-owned temporary path
	if err != nil || string(raw) != "second" {
		t.Fatalf("status file = %q, %v", raw, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o644 {
		t.Fatalf("status file mode = %o, want 644", mode)
	}
	directory, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if mode := directory.Mode().Perm(); mode&0o005 != 0o005 {
		t.Fatalf("status directory mode = %o, want other read and search", mode)
	}
	temporaryFiles, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".status.json.tmp-*"))
	if err != nil || len(temporaryFiles) != 0 {
		t.Fatalf("temporary files = %v, %v", temporaryFiles, err)
	}
}
