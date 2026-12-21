//go:build !windows

package selfremove

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// ADR-0083
func legacyStageCleaner(p Plan) (platformStage, error) {
	script := unixCleanupScript(os.Getpid(), p)
	name, err := writeTempScript(p.DataDir, script, ".printerms-decommission-*.sh", 0o700)
	if err != nil {
		return platformStage{}, err
	}
	launched := false
	defer func() {
		if !launched {
			_ = os.Remove(name)
		}
	}()

	if path, lerr := exec.LookPath("systemd-run"); lerr == nil {
		unit := "printerms-agent-decommission-" + strconv.Itoa(os.Getpid())
		var scheduleErr error
		for _, args := range [][]string{
			{"--quiet", "--collect", "--unit", unit, "/bin/sh", name},
			{"--quiet", "--unit", unit + "-compat", "/bin/sh", name},
		} {
			cmd := exec.Command(path, args...)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if scheduleErr = cmd.Run(); scheduleErr == nil {
				launched = true
				return platformStage{commit: func() error { return nil }}, nil
			}
		}
		if _, statErr := os.Stat("/run/systemd/system"); statErr == nil {
			return platformStage{}, fmt.Errorf("schedule cleaner with systemd-run: %w", scheduleErr)
		}
	}

	if runtime.GOOS == "darwin" {
		path, lerr := exec.LookPath("launchctl")
		if lerr != nil {
			return platformStage{}, fmt.Errorf("locate launchctl for cleaner: %w", lerr)
		}
		label := "com.printerms.agent.decommission." + strconv.Itoa(os.Getpid())
		cmd := exec.Command(path, "submit", "-l", label, "--", "/bin/sh", name)
		if err := cmd.Run(); err != nil {
			return platformStage{}, fmt.Errorf("schedule cleaner with launchctl: %w", err)
		}
		launched = true
		return platformStage{commit: func() error { return nil }}, nil
	}

	cmd := exec.Command("/bin/sh", name)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return platformStage{}, err
	}
	launched = true
	_ = cmd.Process.Release()
	return platformStage{commit: func() error { return nil }}, nil
}

func writeTempScript(dir, content, pattern string, mode os.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	if err := os.Chmod(name, mode); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// ADR-0083
func unixCleanupScript(pid int, p Plan) string {
	return fmt.Sprintf(`#!/bin/sh
# PrinterMS agent self-decommission cleaner (auto-generated). Best effort; all steps ignore errors.
PID=%d
DATA_DIR=%s
CONFIG=%s
BIN=%s

# 1. Wait (bounded, ~30s) while the parent acknowledges the staged cleanup, then exits.
i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 60 ]; do
  sleep 0.5
  i=$((i + 1))
done

# 2. Stop + unregister the service before a restart policy can leave another agent process running.
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now printerms-agent >/dev/null 2>&1
fi
if command -v launchctl >/dev/null 2>&1; then
  launchctl bootout system /Library/LaunchDaemons/com.printerms.agent.plist >/dev/null 2>&1 ||
    launchctl unload /Library/LaunchDaemons/com.printerms.agent.plist >/dev/null 2>&1
  launchctl bootout system/com.printerms.agent.update >/dev/null 2>&1
fi

# 3. Remove the service unit/plist, then state + config + binary, then this script.
rm -f /etc/systemd/system/printerms-agent.service /lib/systemd/system/printerms-agent.service >/dev/null 2>&1
if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload >/dev/null 2>&1; fi
rm -f /Library/LaunchDaemons/com.printerms.agent.plist >/dev/null 2>&1
rm -f /Library/LaunchDaemons/com.printerms.agent.update.plist >/dev/null 2>&1
rm -rf '/Library/Application Support/PrinterMS/AgentUpdate' >/dev/null 2>&1
[ -n "$DATA_DIR" ] && rm -rf "$DATA_DIR" >/dev/null 2>&1
[ -n "$CONFIG" ] && rm -f "$CONFIG" >/dev/null 2>&1
[ -n "$CONFIG" ] && rmdir "$(dirname "$CONFIG")" >/dev/null 2>&1
[ -n "$BIN" ] && rm -f "$BIN" >/dev/null 2>&1
rm -f "$0" >/dev/null 2>&1
exit 0
`, pid, shQuote(p.DataDir), shQuote(p.ConfigPath), shQuote(p.BinaryPath))
}

// ADR-0083
func shQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
