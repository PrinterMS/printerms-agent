//go:build windows

package windowsinstaller

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestFinishTrayInstallationWithoutTrayPayloadIsComplete(t *testing.T) {
	root := t.TempDir()
	paths := Paths{LegacyUninstallDir: filepath.Join(root, "missing-maintenance")}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if err := finishTrayInstallation(paths, ReleaseInfo{}, InstallOptions{}, false, logger); err != nil {
		t.Fatalf("a Setup without a tray payload reported an incomplete installation: %v", err)
	}
}

func TestFinishTrayInstallationKeepsALeftoverMaintenanceCopyOutOfTheResult(t *testing.T) {
	root := t.TempDir()
	leftover := filepath.Join(root, "maintenance")
	if err := os.WriteFile(leftover, []byte("x"), 0o600); err != nil {
		t.Fatalf("write leftover: %v", err)
	}
	if err := removeInstalledSetupAndDirectory(leftover); err == nil {
		t.Fatal("the leftover maintenance path was expected to resist removal")
	}
	paths := Paths{LegacyUninstallDir: leftover}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if err := finishTrayInstallation(paths, ReleaseInfo{}, InstallOptions{}, false, logger); err != nil {
		t.Fatalf("an earlier maintenance copy that was not removed was reported as a tray or shortcut failure: %v", err)
	}
}

func TestFinishTrayInstallationReportsAFailedTrayInstall(t *testing.T) {
	root := t.TempDir()
	blocker := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	trayDir := filepath.Join(blocker, "Tray")
	paths := Paths{
		LegacyUninstallDir: filepath.Join(root, "missing-maintenance"),
		TrayDir:            trayDir,
		TrayPath:           filepath.Join(trayDir, "PrinterMS-Tray.exe"),
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	err := finishTrayInstallation(paths, ReleaseInfo{Development: true}, InstallOptions{TrayPayload: []byte("tray")}, false, logger)
	if err == nil {
		t.Fatal("a tray that could not be installed was reported as complete")
	}
}
