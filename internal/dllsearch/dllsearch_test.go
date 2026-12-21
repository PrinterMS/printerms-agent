// ADR-0062
package dllsearch

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const importPath = "github.com/PrinterMS/printerms-agent/internal/dllsearch"

func withApplied(t *testing.T, value bool) {
	t.Helper()
	previous := applied
	applied = value
	t.Cleanup(func() { applied = previous })
}

func TestRestrictRequestsSystem32Only(t *testing.T) {
	withApplied(t, false)
	var calls []uint32
	if err := restrict(func(flags uint32) error {
		calls = append(calls, flags)
		return nil
	}); err != nil {
		t.Fatalf("restrict: %v", err)
	}
	if len(calls) != 1 || calls[0] != 0x800 {
		t.Fatalf("SetDefaultDllDirectories calls = %#x, want one call with LOAD_LIBRARY_SEARCH_SYSTEM32 (0x800)", calls)
	}
	if !Applied() {
		t.Fatal("Applied() = false after a successful restriction")
	}
}

func TestRestrictReportsFailure(t *testing.T) {
	withApplied(t, false)
	want := errors.New("not supported")
	if err := restrict(func(uint32) error { return want }); !errors.Is(err, want) {
		t.Fatalf("restrict error = %v, want %v", err, want)
	}
	if Applied() {
		t.Fatal("Applied() = true after a failed restriction")
	}
}

func TestPackageImportsOnlySyscall(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range parsed.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			if path != "syscall" && path != "unsafe" {
				t.Errorf("%s imports %q; dllsearch may import only syscall and unsafe", file, path)
			}
		}
	}
}

func TestImportPathSortsBeforeGUILibraries(t *testing.T) {
	for _, library := range []string{
		"github.com/jchv/go-winloader",
		"github.com/rodrigocfd/windigo",
		"github.com/wailsapp/go-webview2",
		"github.com/wailsapp/wails/v2",
		"golang.org/x/sys/windows",
	} {
		if importPath >= library {
			t.Errorf("%s does not sort before %s", importPath, library)
		}
	}
}

func TestWindowsMainPackagesImportDllsearch(t *testing.T) {
	for _, file := range []string{
		"../../cmd/printerms-agent-setup/main_windows.go",
		"../../cmd/printerms-agent-tray/main_windows.go",
	} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, source, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, spec := range parsed.Imports {
			if path, _ := strconv.Unquote(spec.Path.Value); path == importPath {
				found = true
			}
		}
		if !found {
			t.Errorf("%s does not import %s", file, importPath)
		}
	}
}
