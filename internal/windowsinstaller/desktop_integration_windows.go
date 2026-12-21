//go:build windows

package windowsinstaller

import (
	"fmt"
	"log/slog"
	"os"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
	"github.com/PrinterMS/printerms-agent/internal/winfs"
)

func desktopIntegrationFileSDDL(collectorSID string) string {
	return "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;" + collectorSID + ")"
}

func recordDesktopIntegration(paths Paths, trayErr, shortcutErr error, logger *slog.Logger) {
	serviceSID, _, _, err := windows.LookupSID("", `NT SERVICE\`+CollectorServiceName)
	if err == nil {
		err = writeDesktopIntegration(paths.DataDir, serviceSID.String(), windowslayout.DesktopIntegrationResult(trayErr, shortcutErr))
	}
	if err != nil {
		logger.Warn("tray icon and status shortcut result not recorded for the heartbeat", slog.String("error", err.Error()))
	}
}

func writeDesktopIntegration(dataDir, collectorSID string, record windowslayout.DesktopIntegration) error {
	if collectorSID == "" {
		return fmt.Errorf("collector service SID is empty")
	}
	encoded, err := record.Encode()
	if err != nil {
		return err
	}
	nonce, err := winfs.RandomNonce(8)
	if err != nil {
		return err
	}
	destination := windowslayout.DesktopIntegrationPath(dataDir)
	temporary := destination + "." + nonce + ".tmp"
	file, err := winfs.CreateWithSDDL(temporary, desktopIntegrationFileSDDL(collectorSID))
	if err != nil {
		return fmt.Errorf("create the desktop integration record: %w", err)
	}
	committed := false
	defer func() {
		_ = file.Close()
		if !committed {
			_ = os.Remove(temporary)
		}
	}()
	if _, err := file.Write(encoded); err != nil {
		return fmt.Errorf("write the desktop integration record: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync the desktop integration record: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close the desktop integration record: %w", err)
	}
	if err := winfs.Replace(temporary, destination); err != nil {
		return fmt.Errorf("install the desktop integration record: %w", err)
	}
	committed = true
	return nil
}
