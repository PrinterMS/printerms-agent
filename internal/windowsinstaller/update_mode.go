package windowsinstaller

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

func ParseSetupUpdateMode(value string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(value))
	if mode == "" || isSetupUpdateMode(mode) {
		return mode, nil
	}
	return "", fmt.Errorf(setupText("setup.invalidUpdateMode"), strconv.Quote(value))
}

func isSetupUpdateMode(mode string) bool {
	return mode == config.UpdateModeAutomatic || mode == config.UpdateModeApproval || mode == config.UpdateModeManaged
}

// ADR-0125
func newInstallationUpdateMode(requested string) string {
	if isSetupUpdateMode(requested) {
		return requested
	}
	return config.UpdateModeAutomatic
}

func installUpdateMode(existing string, upgrade bool, requested string) string {
	if upgrade && !isSetupUpdateMode(requested) {
		return upgradedUpdateMode(existing)
	}
	return newInstallationUpdateMode(requested)
}

// ADR-0125
func upgradedUpdateMode(existing string) string {
	switch mode := strings.ToLower(strings.TrimSpace(existing)); mode {
	case config.UpdateModeAutomatic, config.UpdateModeApproval, config.UpdateModeManaged:
		return mode
	default:
		return config.UpdateModeApproval
	}
}
