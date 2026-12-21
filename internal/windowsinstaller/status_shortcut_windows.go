//go:build windows

package windowsinstaller

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/installtoken"
)

// ADR-0124
func syncStatusShortcut(ctx context.Context, logger *slog.Logger, release ReleaseInfo, deviceToken []byte, upgrade bool) error {
	var shortcutErr error
	remove, lookup := statusShortcutPlan(upgrade, upgrade && statusShortcutPresent())
	if remove {
		shortcutErr = removeStatusShortcut()
	}
	if lookup && nodeStatusAvailable(ctx, client.New(release.ServerURL, release.Version), release.ServerURL, deviceToken) {
		shortcutErr = writeStatusShortcut(release.ServerURL, deviceToken)
	}
	if shortcutErr != nil {
		logger.Warn("status shortcut not updated", slog.String("error", RedactSecrets(shortcutErr.Error())))
	}
	return shortcutErr
}

func statusShortcutPresent() bool {
	path, err := statusShortcutPath()
	if err != nil {
		return false
	}
	_, err = os.Lstat(path)
	return err == nil
}

func statusShortcutPath() (string, error) {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", fmt.Errorf("resolve the Start menu folder: %w", err)
	}
	return filepath.Join(programs, installtoken.StatusShortcutFileName), nil
}

func writeStatusShortcut(serverURL string, deviceToken []byte) error {
	site := installtoken.AgentSiteFor(serverURL)
	if site == "" || len(deviceToken) == 0 {
		return nil
	}
	path, err := statusShortcutPath()
	if err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, []byte(installtoken.StatusShortcut(site, string(deviceToken))), 0o644); err != nil {
		return fmt.Errorf("write status shortcut: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("install status shortcut: %w", err)
	}
	return nil
}

func removeStatusShortcut() error {
	path, err := statusShortcutPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove status shortcut: %w", err)
	}
	return nil
}
