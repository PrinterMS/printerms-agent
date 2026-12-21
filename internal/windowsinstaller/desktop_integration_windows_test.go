//go:build windows

package windowsinstaller

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
)

func TestWriteDesktopIntegrationRecordsTheResultForTheHeartbeat(t *testing.T) {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	for _, record := range []windowslayout.DesktopIntegration{
		windowslayout.DesktopIntegrationResult(errors.New("tray"), nil),
		windowslayout.DesktopIntegrationResult(nil, nil),
	} {
		if err := writeDesktopIntegration(dataDir, tokenUser.User.Sid.String(), record); err != nil {
			t.Fatalf("writeDesktopIntegration() error = %v", err)
		}
		got, ok := windowslayout.ReadDesktopIntegration(dataDir)
		if !ok || got != record {
			t.Fatalf("recorded %+v, %v; want %+v", got, ok, record)
		}
	}
	leftovers, err := filepath.Glob(filepath.Join(dataDir, "*.tmp"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("temporary records left behind: %v %v", leftovers, err)
	}
}

func TestWriteDesktopIntegrationRefusesAnEmptyServiceSID(t *testing.T) {
	dataDir := t.TempDir()
	record := windowslayout.DesktopIntegration{TrayIcon: proto.DesktopIntegrationOK, StatusShortcut: proto.DesktopIntegrationOK}
	if err := writeDesktopIntegration(dataDir, "", record); err == nil {
		t.Fatal("a record without the collector service SID was written")
	}
	if _, err := os.Stat(windowslayout.DesktopIntegrationPath(dataDir)); !os.IsNotExist(err) {
		t.Fatalf("record exists after a refused write: %v", err)
	}
}
