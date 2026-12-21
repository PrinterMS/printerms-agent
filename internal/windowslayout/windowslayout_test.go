package windowslayout

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLayoutPaths(t *testing.T) {
	programData := filepath.Join("C:", "ProgramData")
	programFiles := filepath.Join("C:", "Program Files")
	cases := map[string]string{
		MaintenancePath(programData):            filepath.Join(programData, "PrinterMS", "Installer", "Maintenance", "PrinterMS-Agent-Maintenance.exe"),
		LegacyMaintenanceDirectory(programData): filepath.Join(programData, "PrinterMS", "Installer", "Uninstall"),
		StatusFile(programData):                 filepath.Join(programData, "PrinterMS", "AgentStatus", "status.json"),
		AgentDataDirectory(programData):         filepath.Join(programData, "PrinterMS", "Agent"),
		TrayPath(programFiles):                  filepath.Join(programFiles, "PrinterMS", "Tray", "printerms-agent-tray.exe"),
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("path = %q, want %q", got, want)
		}
	}
}

func TestTrayLivesOutsideTheInstallationDirectory(t *testing.T) {
	programFiles := filepath.Join("C:", "Program Files")
	installDir := filepath.Join(programFiles, "PrinterMS", "Agent")
	if strings.HasPrefix(TrayPath(programFiles), installDir+string(filepath.Separator)) {
		t.Fatalf("tray %q is inside the installation directory", TrayPath(programFiles))
	}
}

func TestTrayRunCommandQuotesThePath(t *testing.T) {
	command := trayRunCommand(filepath.Join("C:", "Program Files"))
	if !strings.HasPrefix(command, `"`) || !strings.HasSuffix(command, `printerms-agent-tray.exe"`) {
		t.Fatalf("Run command %q is not a quoted executable path", command)
	}
}

func TestMaintenanceNameReplacesTheSetupName(t *testing.T) {
	if MaintenanceExecutableName == LegacyMaintenanceExecutableName {
		t.Fatal("the maintenance program still uses the downloaded Setup's name")
	}
}
