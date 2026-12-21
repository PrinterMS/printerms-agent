//go:build windows

package dllsearch

import (
	"errors"
	"testing"
)

func TestInitRestrictedSearchPath(t *testing.T) {
	if !Applied() {
		t.Fatal("init did not restrict the DLL search path")
	}
	if err := setDefaultDllDirectories(loadLibrarySearchSystem32); err != nil {
		t.Fatalf("SetDefaultDllDirectories: %v", err)
	}
}

func TestFailClosedExits(t *testing.T) {
	previous := exitProcess
	t.Cleanup(func() { exitProcess = previous })
	code := -1
	exitProcess = func(status int) { code = status }
	failClosed(errors.New("boom"))
	if code != 1 {
		t.Fatalf("exit status = %d, want 1", code)
	}
}
