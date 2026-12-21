//go:build windows

package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCreatePrivateExclusiveReadableLetsAReaderOpenTheLiveFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "live.jsonl")
	file, err := CreatePrivateExclusiveReadable(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.WriteString("line\n"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // test temp file
	if err != nil || string(raw) != "line\n" {
		t.Fatalf("a reader must see the live file: %q, %v", raw, err)
	}
	if _, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil { //nolint:gosec // test temp file
		t.Fatal("a second writer must stay locked out")
	}
}

func TestCreatePrivateExclusiveKeepsReadersOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	file, err := CreatePrivateExclusive(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := os.ReadFile(path); err == nil { //nolint:gosec // test temp file
		t.Fatal("an exclusive private file must not open for reading while it is written")
	}
}
