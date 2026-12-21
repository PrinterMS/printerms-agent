//go:build windows

package selfremove

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsProtocolUsesOnlyFixedNamesUnderState(t *testing.T) {
	paths := windowsProtocolPaths(`C:\ProgramData\PrinterMS\Agent`)
	for name, path := range map[string]string{
		"request": paths.request, "pending": paths.pending, "commit": paths.commit,
		"accepted": paths.accepted, "armed": paths.armed,
	} {
		if !strings.HasPrefix(path, `C:\ProgramData\PrinterMS\Agent\decommission.`) {
			t.Errorf("%s path escaped state: %q", name, path)
		}
	}
}

func TestWindowsRemovalBoundaryBlocksCriticalDescendantsAndTopLevelDirectories(t *testing.T) {
	if !windowsPathWithin(`C:\Windows`, `C:\Windows\System32`) {
		t.Fatal("Windows descendant was not recognized as protected")
	}
	if windowsPathWithin(`C:\Windows`, `C:\Windows-old\Agent`) {
		t.Fatal("similarly prefixed sibling was treated as protected descendant")
	}
	if !windowsTopLevelDirectory(`D:\Data`) {
		t.Fatal("top-level volume directory was not recognized")
	}
	if windowsTopLevelDirectory(`D:\Company\PrinterMS`) {
		t.Fatal("dedicated nested directory was treated as top-level")
	}
}

func TestCleanupTargetsIncludeInstalledNativeSetup(t *testing.T) {
	request := cleanupRequest{
		InstallDir: `C:\Program Files\PrinterMS\Agent`,
		Plan:       Plan{BinaryPath: `C:\Program Files\PrinterMS\Agent\printerms-agent.exe`},
	}
	want := `C:\Program Files\PrinterMS\Agent\PrinterMS-Agent-Setup.exe`
	for _, target := range cleanupTargets(request) {
		if strings.EqualFold(target.path, want) {
			return
		}
	}
	t.Fatalf("cleanup targets do not include installed Setup %q", want)
}

func TestWindowsUpdateDataDirUsesKnownProgramDataSubdirectory(t *testing.T) {
	roots, err := resolveWindowsRemovalRoots()
	if err != nil {
		t.Fatalf("resolveWindowsRemovalRoots: %v", err)
	}
	if got, want := windowsUpdateDataDir(), filepath.Join(roots.programData, "PrinterMS", "AgentUpdate"); got != want {
		t.Fatalf("windowsUpdateDataDir = %q, want %q", got, want)
	}
}

func TestWindowsHelperFailurePreservesPhaseAndCause(t *testing.T) {
	cause := errors.New("request validation failed")
	err := helperFailure(windowsHelperExitRequest, cause)
	var helperErr *windowsHelperError
	if !errors.As(err, &helperErr) {
		t.Fatal("helper failure lost its SCM phase code")
	}
	if helperErr.code != windowsHelperExitRequest {
		t.Fatalf("helper phase code = %d, want %d", helperErr.code, windowsHelperExitRequest)
	}
	if !errors.Is(err, cause) {
		t.Fatal("helper failure lost its diagnostic cause")
	}
}
