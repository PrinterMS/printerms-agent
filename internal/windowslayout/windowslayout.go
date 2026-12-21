package windowslayout

import "path/filepath"

const (
	CollectorServiceName = "printerms-agent"

	// ADR-0128
	TrayExecutableName = "printerms-agent-tray.exe"

	MaintenanceExecutableName       = "PrinterMS-Agent-Maintenance.exe"
	LegacyMaintenanceExecutableName = "PrinterMS-Agent-Setup.exe"

	RestartServiceArgument = "--restart-service"

	maintenanceDirectoryName       = "Maintenance"
	legacyMaintenanceDirectoryName = "Uninstall"
)

func InstallerRoot(programData string) string {
	return filepath.Join(programData, "PrinterMS", "Installer")
}

func MaintenanceDirectory(programData string) string {
	return filepath.Join(InstallerRoot(programData), maintenanceDirectoryName)
}

func MaintenancePath(programData string) string {
	return filepath.Join(MaintenanceDirectory(programData), MaintenanceExecutableName)
}

func LegacyMaintenanceDirectory(programData string) string {
	return filepath.Join(InstallerRoot(programData), legacyMaintenanceDirectoryName)
}

// ADR-0128
func AgentDataDirectory(programData string) string {
	return filepath.Join(programData, "PrinterMS", "Agent")
}

// ADR-0128
func StatusDirectory(programData string) string {
	return filepath.Join(programData, "PrinterMS", "AgentStatus")
}

func StatusFile(programData string) string {
	return filepath.Join(StatusDirectory(programData), "status.json")
}

// ADR-0128
func TrayDirectory(programFiles string) string {
	return filepath.Join(programFiles, "PrinterMS", "Tray")
}

func TrayPath(programFiles string) string {
	return filepath.Join(TrayDirectory(programFiles), TrayExecutableName)
}

func trayRunCommand(programFiles string) string {
	return `"` + TrayPath(programFiles) + `"`
}
