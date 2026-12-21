package windowslayout

import (
	"encoding/json"
	"path/filepath"
	"slices"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

const (
	desktopIntegrationFileName = "desktop_integration.json"
	maxDesktopIntegrationBytes = 256
)

type DesktopIntegration struct {
	TrayIcon       string `json:"tray_icon"`
	StatusShortcut string `json:"status_shortcut"`
}

func DesktopIntegrationPath(dataDir string) string {
	return filepath.Join(dataDir, desktopIntegrationFileName)
}

func DesktopIntegrationResult(trayErr, shortcutErr error) DesktopIntegration {
	state := func(err error) string {
		if err != nil {
			return proto.DesktopIntegrationFailed
		}
		return proto.DesktopIntegrationOK
	}
	return DesktopIntegration{TrayIcon: state(trayErr), StatusShortcut: state(shortcutErr)}
}

func (d DesktopIntegration) Encode() ([]byte, error) {
	return json.Marshal(d)
}

func ReadDesktopIntegration(dataDir string) (DesktopIntegration, bool) {
	raw, err := atomicfile.ReadBounded(DesktopIntegrationPath(dataDir), maxDesktopIntegrationBytes)
	if err != nil {
		return DesktopIntegration{}, false
	}
	var record DesktopIntegration
	if err := json.Unmarshal(raw, &record); err != nil ||
		!slices.Contains(proto.DesktopIntegrationStates, record.TrayIcon) ||
		!slices.Contains(proto.DesktopIntegrationStates, record.StatusShortcut) {
		return DesktopIntegration{}, false
	}
	return record, true
}
