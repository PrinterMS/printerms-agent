//go:build windows

package windowsinstaller

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// ADR-0122
func ReportSetupArgumentError(message string, quiet bool) {
	fmt.Fprintln(os.Stderr, "PrinterMS Setup:", message)
	if !quiet {
		showSetupErrorDialog(message + setupText("setup.nNNothingWasChangedOnThisComputer"))
	}
}

func ReportRestartFailure(message string, quiet bool) {
	fmt.Fprintln(os.Stderr, "PrinterMS Setup:", message)
	if !quiet {
		showSetupErrorDialog(setupText("setup.theAgentServiceCouldNotBeRestarted") + "\n\n" + message)
	}
}

func showSetupErrorDialog(message string) {
	text, textErr := windows.UTF16PtrFromString(message)
	caption, captionErr := windows.UTF16PtrFromString(setupText("setup.printermsSetup"))
	if textErr != nil || captionErr != nil {
		return
	}
	_, _ = windows.MessageBox(0, text, caption, windows.MB_OK|windows.MB_ICONERROR)
}
