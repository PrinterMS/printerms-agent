//go:build windows

package windowslayout

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRetireFileRemovesAFileNobodyRuns(t *testing.T) {
	path := filepath.Join(t.TempDir(), TrayExecutableName)
	if err := os.WriteFile(path, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RetireFile(path); err != nil {
		t.Fatalf("RetireFile() error = %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("tray file survived: %v", err)
	}
	if err := RetireFile(path); err != nil {
		t.Fatalf("RetireFile() of a missing file error = %v", err)
	}
}

func TestRemoveStatusDirectoryKeepsUnexpectedFiles(t *testing.T) {
	programData := t.TempDir()
	directory := StatusDirectory(programData)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"status.json", ".status.json.tmp-abc"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveStatusDirectory(programData); err != nil {
		t.Fatalf("RemoveStatusDirectory() error = %v", err)
	}
	if _, err := os.Stat(directory); !os.IsNotExist(err) {
		t.Fatalf("status folder survived: %v", err)
	}

	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	unexpected := filepath.Join(directory, "notes.txt")
	if err := os.WriteFile(unexpected, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveStatusDirectory(programData); err == nil {
		t.Fatal("RemoveStatusDirectory() removed a folder holding an unexpected file")
	}
	if _, err := os.Stat(unexpected); err != nil {
		t.Fatalf("unexpected file was removed: %v", err)
	}
}
