//go:build windows

package windowsinstaller

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
)

const holdOpenEnvironment = "PRINTERMS_TEST_HOLD_OPEN"

func TestHoldOpenHelper(t *testing.T) {
	if os.Getenv(holdOpenEnvironment) == "" {
		t.Skip("runs only as the child process of another test")
	}
	_, _ = os.Stdout.WriteString("r")
	_, _ = os.Stdin.Read(make([]byte, 1))
}

func runCopyOfTestBinary(t *testing.T, path string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, binary, 0o700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(path, "-test.run=^TestHoldOpenHelper$")
	command.Env = append(os.Environ(), holdOpenEnvironment+"=1")
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = command.Wait()
	})
	if _, err := stdout.Read(make([]byte, 1)); err != nil {
		t.Fatalf("the running copy did not start: %v", err)
	}
}

func pathsDeletedAtRestart(t *testing.T) []string {
	t.Helper()
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close() //nolint:errcheck // read-only handle
	paths, _, err := key.GetStringsValue("PendingFileRenameOperations")
	if err != nil {
		t.Fatalf("read the deletions scheduled for the restart: %v", err)
	}
	return paths
}

// ADR-0128
func TestUninstallFreesTheNamesOfRunningFiles(t *testing.T) {
	requireElevatedBoundaryTest(t)
	directory := t.TempDir()
	agentPath := filepath.Join(directory, AgentExecutableName)
	maintenancePath := filepath.Join(directory, windowslayout.MaintenanceExecutableName)
	runCopyOfTestBinary(t, agentPath)
	runCopyOfTestBinary(t, maintenancePath)

	if err := removeInstalledPayloadKeepingSetup(directory); err != nil {
		t.Fatalf("remove the payload: %v", err)
	}
	if err := removeInstalledSetupAndDirectory(directory); err != nil {
		t.Fatalf("remove the maintenance copy: %v", err)
	}

	scheduled := pathsDeletedAtRestart(t)
	for _, path := range []string{agentPath, maintenancePath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("%s still holds its installed name: %v", filepath.Base(path), err)
		}
		for _, entry := range scheduled {
			if strings.HasSuffix(strings.ToLower(entry), strings.ToLower(path)) {
				t.Errorf("the restart would delete a reinstalled %s", filepath.Base(path))
			}
		}
	}
}
