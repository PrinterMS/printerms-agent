package windowslayout

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func TestDesktopIntegrationResultMarksEachFailure(t *testing.T) {
	failure := errors.New("failed")
	for _, test := range []struct {
		tray, shortcut error
		want           DesktopIntegration
	}{
		{nil, nil, DesktopIntegration{TrayIcon: proto.DesktopIntegrationOK, StatusShortcut: proto.DesktopIntegrationOK}},
		{failure, nil, DesktopIntegration{TrayIcon: proto.DesktopIntegrationFailed, StatusShortcut: proto.DesktopIntegrationOK}},
		{nil, failure, DesktopIntegration{TrayIcon: proto.DesktopIntegrationOK, StatusShortcut: proto.DesktopIntegrationFailed}},
		{failure, failure, DesktopIntegration{TrayIcon: proto.DesktopIntegrationFailed, StatusShortcut: proto.DesktopIntegrationFailed}},
	} {
		if got := DesktopIntegrationResult(test.tray, test.shortcut); got != test.want {
			t.Fatalf("DesktopIntegrationResult(%v, %v) = %+v, want %+v", test.tray, test.shortcut, got, test.want)
		}
	}
}

func TestReadDesktopIntegrationRoundTrip(t *testing.T) {
	dataDir := t.TempDir()
	if _, ok := ReadDesktopIntegration(dataDir); ok {
		t.Fatal("a missing record was read as a Setup result")
	}
	want := DesktopIntegration{TrayIcon: proto.DesktopIntegrationFailed, StatusShortcut: proto.DesktopIntegrationOK}
	encoded, err := want.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(DesktopIntegrationPath(dataDir), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadDesktopIntegration(dataDir)
	if !ok || got != want {
		t.Fatalf("ReadDesktopIntegration() = %+v, %v, want %+v", got, ok, want)
	}
}

func TestReadDesktopIntegrationRejectsUnexpectedContent(t *testing.T) {
	for name, content := range map[string]string{
		"not json":        "tray failed",
		"unknown state":   `{"tray_icon":"broken","status_shortcut":"ok"}`,
		"missing state":   `{"tray_icon":"ok"}`,
		"oversized value": `{"tray_icon":"ok","status_shortcut":"ok","padding":"` + strings.Repeat("x", maxDesktopIntegrationBytes) + `"}`,
	} {
		dataDir := t.TempDir()
		if err := os.WriteFile(DesktopIntegrationPath(dataDir), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, ok := ReadDesktopIntegration(dataDir); ok {
			t.Fatalf("%s: ReadDesktopIntegration() accepted %+v", name, got)
		}
	}
}
