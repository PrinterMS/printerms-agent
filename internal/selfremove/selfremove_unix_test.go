//go:build !windows

package selfremove

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteTempScriptUsesSharedDirectory(t *testing.T) {
	dir := t.TempDir()
	wantContent := "#!/bin/sh\nexit 0\n"

	name, err := writeTempScript(dir, wantContent, ".printerms-cleaner-*.sh", 0o700)
	if err != nil {
		t.Fatalf("writeTempScript: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(name) })

	if got := filepath.Dir(name); got != dir {
		t.Fatalf("script directory = %q, want %q", got, dir)
	}
	info, err := os.Stat(name)
	if err != nil {
		t.Fatalf("stat script: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Errorf("script permissions = %04o, want 0700", got)
	}
	content, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read script: %v", err)
	}
	if got := string(content); got != wantContent {
		t.Errorf("script content = %q, want %q", got, wantContent)
	}
}

func TestShQuote(t *testing.T) {
	cases := map[string]string{
		"":                               "''",
		"/var/lib/printerms-agent":       "'/var/lib/printerms-agent'",
		"/Library/Application Support/X": "'/Library/Application Support/X'",
		"weird'path":                     `'weird'\''path'`,
	}
	for in, want := range cases {
		if got := shQuote(in); got != want {
			t.Errorf("shQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUnixCleanupScriptContent(t *testing.T) {
	s := unixCleanupScript(4321, Plan{
		DataDir:    "/var/lib/printerms-agent",
		ConfigPath: "/etc/printerms-agent/agent.json",
		BinaryPath: "/usr/local/bin/printerms-agent",
	})
	for _, want := range []string{
		"#!/bin/sh",
		"PID=4321",
		"DATA_DIR='/var/lib/printerms-agent'",
		"CONFIG='/etc/printerms-agent/agent.json'",
		"BIN='/usr/local/bin/printerms-agent'",
		"systemctl disable --now printerms-agent",
		"launchctl bootout system /Library/LaunchDaemons/com.printerms.agent.plist",
		`rm -rf "$DATA_DIR"`,
		`rmdir "$(dirname "$CONFIG")"`,
		`rm -f "$BIN"`,
		`kill -0 "$PID"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("generated script missing %q\n---\n%s", want, s)
		}
	}
}

func TestUnixCleanupScriptIsValidSh(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	for _, p := range []Plan{
		{DataDir: "/var/lib/printerms-agent", ConfigPath: "/etc/printerms-agent/agent.json", BinaryPath: "/usr/local/bin/printerms-agent"},
		{DataDir: "/Library/Application Support/PrinterMS/Agent", ConfigPath: "", BinaryPath: "/usr/local/bin/printerms-agent"},
		{DataDir: "/home/pi/odd 'quote' dir", ConfigPath: "/home/pi/odd 'quote' dir/agent.json", BinaryPath: "/usr/local/bin/printerms-agent"},
	} {
		script := unixCleanupScript(1000, p)
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("sh -n rejected generated script for %+v: %v\n%s\n---\n%s", p, err, out, script)
		}
	}
}
