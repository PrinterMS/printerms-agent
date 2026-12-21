package installtoken

import (
	"os"
	"path/filepath"
	"testing"
)

const token = "K7QM4P2XABCDEFGHIJKLMNOPQR"

func TestFromInstallerFileName(t *testing.T) {
	for name, want := range map[string]string{
		"PrinterMS-Agent-Setup-" + token + ".exe":                      token,
		"printerms-agent-setup-k7qm4p2xabcdefghijklmnopqr.EXE":         token,
		"PrinterMS-Agent-Setup-" + token + " (1).exe":                  token,
		"PrinterMS-Agent-Setup-" + token + "(2).exe":                   token,
		"PrinterMS-Agent-Setup-" + token + "-1.exe":                    token,
		"PrinterMS-Agent-Setup-" + token + "_12.exe":                   token,
		`C:\Users\x\Downloads\PrinterMS-Agent-Setup-` + token + `.exe`: token,
		"/Volumes/x/PrinterMS-Agent-" + token + ".pkg":                 token,
		"PrinterMS-Agent-" + token + " (3).pkg":                        token,
		"PrinterMS-Agent-Setup.exe":                                    "",
		"PrinterMS-Agent-Setup-" + token[:25] + ".exe":                 "",
		"PrinterMS-Agent-Setup-" + token + "1.exe":                     "",
		"PrinterMS-Agent-Setup-" + token[:25] + "0.exe":                "",
		"Other-" + token + ".exe":                                      "",
		"PrinterMS-Agent-Setup-" + token + ".exe.txt":                  "",
	} {
		if got := FromInstallerFileName(name); got != want {
			t.Errorf("%q => %q, want %q", name, got, want)
		}
	}
}

func TestParseHintAndFile(t *testing.T) {
	if _, err := Parse("too-short"); err == nil {
		t.Fatal("short token accepted")
	}
	if got, err := Parse(" " + "k7qm4p2xabcdefghijklmnopqr\n"); err != nil || got != token {
		t.Fatalf("Parse = %q, %v", got, err)
	}
	if Hint(token) != "…OPQR" || Hint("ab") != "" {
		t.Fatalf("hint %q", Hint(token))
	}
	dir := t.TempDir()
	if got, err := Read(dir); got != "" || err != nil {
		t.Fatalf("missing file: %q %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(dir); got != token || err != nil {
		t.Fatalf("Read = %q, %v", got, err)
	}
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dir); err != nil {
		t.Fatalf("second remove: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dir, FileName), []byte("garbage"), 0o600)
	if _, err := Read(dir); err == nil {
		t.Fatal("garbage token file accepted")
	}
}
