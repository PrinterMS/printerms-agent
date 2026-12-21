package agent

import (
	"runtime"

	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
)

var desktopIntegrationReported = runtime.GOOS == "windows"

func (a *Agent) reportDesktopIntegration(health *proto.AgentHealth) {
	if !desktopIntegrationReported {
		return
	}
	health.DesktopIntegrationProtocol = proto.DesktopIntegrationProtocolVersion
	if a.cfg == nil {
		return
	}
	if record, ok := windowslayout.ReadDesktopIntegration(a.cfg.DataDir); ok {
		health.TrayIconState = record.TrayIcon
		health.StatusShortcutState = record.StatusShortcut
	}
}
