package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWritePrivateAtomicallyReplacesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "state.json")
	if err := WritePrivate(path, []byte("first")); err != nil {
		t.Fatalf("first WritePrivate() error = %v", err)
	}
	if err := WritePrivate(path, []byte("second")); err != nil {
		t.Fatalf("replacement WritePrivate() error = %v", err)
	}

	raw, err := os.ReadFile(path) //nolint:gosec // test-owned temporary path
	if err != nil || string(raw) != "second" {
		t.Fatalf("state file = %q, %v", raw, err)
	}
	if err := ValidatePrivate(path); err != nil {
		t.Fatalf("state file privacy: %v", err)
	}
	temporaryFiles, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".state.json.tmp-*"))
	if err != nil || len(temporaryFiles) != 0 {
		t.Fatalf("temporary files = %v, %v", temporaryFiles, err)
	}
}

func TestReadBoundedAcceptsExactLimitAndRejectsLargerFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("1234"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	raw, err := ReadBounded(path, 4)
	if err != nil || string(raw) != "1234" {
		t.Fatalf("exact-limit ReadBounded() = %q, %v", raw, err)
	}
	if _, err := ReadBounded(path, 3); err == nil {
		t.Fatal("oversized ReadBounded() unexpectedly succeeded")
	}
}

func TestReadBoundedRejectsInvalidArgumentsAndPreservesMissingError(t *testing.T) {
	if _, err := ReadBounded("", 1); err == nil {
		t.Fatal("empty-path ReadBounded() unexpectedly succeeded")
	}
	if _, err := ReadBounded(filepath.Join(t.TempDir(), "missing"), 0); err == nil {
		t.Fatal("zero-limit ReadBounded() unexpectedly succeeded")
	}
	if _, err := ReadBounded(filepath.Join(t.TempDir(), "missing"), 1); !os.IsNotExist(err) {
		t.Fatalf("missing ReadBounded() error = %v, want os.ErrNotExist", err)
	}
}
