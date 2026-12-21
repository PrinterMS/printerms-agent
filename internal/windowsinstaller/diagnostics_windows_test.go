//go:build windows

package windowsinstaller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadRegularFileTailDropsPartialFirstLine(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "agent.log")
	payload := "dca_live_SECRET_SHOULD_NOT_SURVIVE_" + strings.Repeat("x", 64) + "\nvisible diagnostic\n"
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	tail, err := readRegularFileTailNoFollow(path, 32)
	if err != nil {
		t.Fatal(err)
	}
	if tail != "visible diagnostic\n" {
		t.Fatalf("diagnostic tail = %q", tail)
	}
}

func TestReadRegularFileTailRejectsDirectory(t *testing.T) {
	t.Parallel()

	if _, err := readRegularFileTailNoFollow(t.TempDir(), 1024); err == nil {
		t.Fatal("directory was accepted as an agent diagnostic log")
	}
}
