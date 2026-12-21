// ADR-0103
package selfremove

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func platformContext(goos string) build.Context {
	ctx := build.Default
	ctx.GOOS = goos
	ctx.GOARCH = "arm64"
	ctx.CgoEnabled = false
	return ctx
}

func packageSymbols(t *testing.T, goos string) (map[string][]string, []string) {
	t.Helper()
	ctx := platformContext(goos)
	pkg, err := ctx.ImportDir(".", 0)
	if err != nil {
		t.Fatalf("GOOS=%s: package does not resolve: %v", goos, err)
	}
	symbols := map[string][]string{}
	fset := token.NewFileSet()
	for _, name := range pkg.GoFiles {
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv != nil {
					continue
				}
				symbols[d.Name.Name] = append(symbols[d.Name.Name], name)
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						symbols[s.Name.Name] = append(symbols[s.Name.Name], name)
					case *ast.ValueSpec:
						for _, id := range s.Names {
							if id.Name != "_" {
								symbols[id.Name] = append(symbols[id.Name], name)
							}
						}
					}
				}
			}
		}
	}
	return symbols, pkg.GoFiles
}

func TestNoSymbolIsDefinedTwiceOnAnyPlatform(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows", "freebsd"} {
		symbols, _ := packageSymbols(t, goos)
		for name, files := range symbols {
			if len(files) > 1 {
				t.Errorf("GOOS=%s defines %s in more than one file: %v", goos, name, files)
			}
		}
	}
}

func TestEveryPlatformHasOnePrivilegedHelperAndStageCleaner(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows", "freebsd"} {
		symbols, _ := packageSymbols(t, goos)
		for _, name := range []string{"RunPrivilegedHelper", "stageCleaner"} {
			if got := len(symbols[name]); got != 1 {
				t.Errorf("GOOS=%s defines %s %d times (%v), want exactly once", goos, name, got, symbols[name])
			}
		}
	}
}

func TestFallbackFilesExcludeDarwinAndKeepOtherUnixes(t *testing.T) {
	for _, name := range []string{"helper_other.go", "stage_unix_nonlinux.go"} {
		for goos, want := range map[string]bool{"linux": false, "windows": false, "darwin": false, "freebsd": true} {
			ctx := platformContext(goos)
			got, err := ctx.MatchFile(".", name)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if got != want {
				t.Errorf("%s builds on GOOS=%s = %v, want %v", name, goos, got, want)
			}
		}
	}
}

func TestPosixMarkerHelpersAreSharedByLinuxAndDarwinOnly(t *testing.T) {
	const posix = "helper_posix.go"
	if _, err := os.Stat(posix); err != nil {
		t.Fatalf("%s is missing: the platform-neutral marker helpers must move there: %v", posix, err)
	}
	for goos, want := range map[string]bool{"linux": true, "darwin": true, "windows": false, "freebsd": false} {
		ctx := platformContext(goos)
		got, err := ctx.MatchFile(".", posix)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s builds on GOOS=%s = %v, want %v", posix, goos, got, want)
		}
	}

	shared := []string{"trustedMarker", "markerPaths", "protocolPaths", "writeMarker", "waitForCommit", "removeIfPresent"}
	for _, goos := range []string{"linux", "darwin"} {
		symbols, _ := packageSymbols(t, goos)
		for _, name := range shared {
			files := symbols[name]
			if len(files) != 1 || files[0] != posix {
				t.Errorf("GOOS=%s: %s defined in %v, want only in %s", goos, name, files, posix)
			}
		}
		if len(symbols["validateHelperRequest"]) != 1 {
			t.Errorf("GOOS=%s: validateHelperRequest defined %d times, want once", goos, len(symbols["validateHelperRequest"]))
		}
	}
}

func TestDarwinHasItsOwnStageFileAndNoLinuxOnlyFiles(t *testing.T) {
	_, files := packageSymbols(t, "darwin")
	if !slices.Contains(files, "stage_darwin.go") {
		t.Errorf("darwin build files = %v, want stage_darwin.go among them", files)
	}
	for _, name := range files {
		if filepath.Base(name) == "helper_linux.go" || filepath.Base(name) == "stage_linux.go" {
			t.Errorf("darwin must not build %s", name)
		}
	}
}

func TestDarwinBuildsTheLaunchdDecommissionHelperAndNoOtherPlatformDoes(t *testing.T) {
	const helper = "helper_darwin.go"
	for goos, want := range map[string]bool{"darwin": true, "linux": false, "windows": false, "freebsd": false} {
		ctx := platformContext(goos)
		got, err := ctx.MatchFile(".", helper)
		if err != nil {
			t.Fatalf("%s: %v", helper, err)
		}
		if got != want {
			t.Errorf("%s builds on GOOS=%s = %v, want %v", helper, goos, got, want)
		}
	}
	symbols, _ := packageSymbols(t, "darwin")
	if got := symbols["RunCleanup"]; len(got) != 1 {
		t.Errorf("GOOS=darwin defines RunCleanup in %v, want exactly one file", got)
	}
	for name, files := range symbols {
		if slices.Contains(files, helper) && len(files) > 1 {
			t.Errorf("GOOS=darwin: %s from %s is also defined in %v", name, helper, files)
		}
	}
}
