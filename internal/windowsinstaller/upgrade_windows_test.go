//go:build windows

package windowsinstaller

import "testing"

func TestFirstWindowsCommandArgumentHandlesQuotedProgramFilesPath(t *testing.T) {
	command := `"C:\Program Files\PrinterMS\Agent\printerms-agent.exe" --config "C:\Program Files\PrinterMS\Agent\agent.json"`
	got, ok := firstWindowsCommandArgument(command)
	if !ok {
		t.Fatal("firstWindowsCommandArgument rejected a quoted service command")
	}
	if want := `C:\Program Files\PrinterMS\Agent\printerms-agent.exe`; got != want {
		t.Fatalf("first argument = %q, want %q", got, want)
	}
}

func TestFirstWindowsCommandArgumentRejectsUnterminatedQuote(t *testing.T) {
	if _, ok := firstWindowsCommandArgument(`"C:\Program Files\PrinterMS\Agent\printerms-agent.exe`); ok {
		t.Fatal("unterminated quoted service command was accepted")
	}
}

func TestLoadExistingInstallationServiceCommandRequiresExactConfigArgument(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		commandLine string
		wantValid   bool
	}{
		{
			name:        "exact collector command",
			commandLine: `"C:\Program Files\PrinterMS\Agent\printerms-agent.exe" --config "C:\Program Files\PrinterMS\Agent\agent.json"`,
			wantValid:   true,
		},
		{
			name:        "substring in another value",
			commandLine: `"C:\Program Files\PrinterMS\Agent\printerms-agent.exe" --label "C:\Program Files\PrinterMS\Agent\agent.json"`,
		},
		{
			name:        "config suffix",
			commandLine: `"C:\Program Files\PrinterMS\Agent\printerms-agent.exe" --config "C:\Program Files\PrinterMS\Agent\agent.json.evil"`,
		},
		{
			name:        "additional argument",
			commandLine: `"C:\Program Files\PrinterMS\Agent\printerms-agent.exe" --config "C:\Program Files\PrinterMS\Agent\agent.json" --privileged-update-helper`,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, _, valid := parseCollectorServiceCommand(test.commandLine)
			if valid != test.wantValid {
				t.Fatalf("service command validity = %v, want %v", valid, test.wantValid)
			}
		})
	}
}
