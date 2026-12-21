//go:build windows

package windowsinstaller

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/winfs"
	"golang.org/x/sys/windows"
)

func startWaitableProcess(t *testing.T, arguments ...string) (*exec.Cmd, windows.Handle) {
	t.Helper()
	command := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), arguments...)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(command.Process.Pid))
	if err != nil {
		_ = command.Process.Kill()
		t.Fatal(err)
	}
	return command, handle
}

func TestWatchProcessExitCallsOnExitWhenTheProcessEnds(t *testing.T) {
	command, handle := startWaitableProcess(t, "/c", "ping -n 2 127.0.0.1 >nul")
	exited := make(chan struct{})
	stop, err := watchProcessExit(handle, func() { close(exited) })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	_ = command.Wait()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("the watcher did not report the exit")
	}
}

func TestWatchProcessExitStopDoesNotReportAnExit(t *testing.T) {
	command, handle := startWaitableProcess(t, "/c", "ping -n 30 127.0.0.1 >nul")
	defer func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	}()
	var calls atomic.Int32
	stop, err := watchProcessExit(handle, func() { calls.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if calls.Load() != 0 {
		t.Fatal("stop reported an exit")
	}
}

func TestParentProcessIDFindsTheTestRunner(t *testing.T) {
	parent, err := parentProcessID(windows.GetCurrentProcessId())
	if err != nil {
		t.Fatal(err)
	}
	if parent != uint32(os.Getppid()) {
		t.Fatalf("parent = %d, want %d", parent, os.Getppid())
	}
}

func TestConsoleBoundActivationWithoutAPipeWaitsForTheCaller(t *testing.T) {
	if stdoutIsPipe() {
		t.Skip("standard output of this test run is a pipe")
	}
	ctx, cancel := context.WithCancel(context.Background())
	activation, stop := consoleBoundActivation(ctx)
	defer stop()
	if activation.Err() != nil {
		t.Fatal("activation ended before the caller")
	}
	cancel()
	if activation.Err() == nil {
		t.Fatal("activation outlived the caller")
	}
}

func TestQuietInstallStartsTheTrayOnlyForASignedInUser(t *testing.T) {
	options := installOptionsFor(UIOptions{Quiet: true})
	if options.StartTray != runsForSignedInUser() {
		t.Fatalf("quiet StartTray = %v, signed-in user = %v", options.StartTray, runsForSignedInUser())
	}
	if !installOptionsFor(UIOptions{}).StartTray {
		t.Fatal("a windowed Setup must start the tray")
	}
}

func TestWebViewProfileNamesAndDescriptor(t *testing.T) {
	nonce, err := winfs.RandomNonce(16)
	if err != nil {
		t.Fatal(err)
	}
	if !isWebViewProfileName(webViewProfilePrefix + nonce) {
		t.Fatal("a generated profile name was not recognised")
	}
	for _, name := range []string{"EBWebView", webViewProfilePrefix, webViewProfilePrefix + "..", "run-NOTHEX", nonce} {
		if isWebViewProfileName(name) {
			t.Fatalf("%q was taken for a profile folder", name)
		}
	}
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	sddl := webViewProfileSDDL(user)
	if !strings.Contains(sddl, ";;;"+user+")") {
		t.Fatalf("profile descriptor %q does not grant the Setup account", sddl)
	}
	if _, err := windows.SecurityDescriptorFromString(sddl); err != nil {
		t.Fatalf("profile descriptor does not parse: %v", err)
	}
}

func TestWebViewStartupWatchdog(t *testing.T) {
	stalled := &InstallerUI{}
	quits := 0
	stalled.watchWebViewStartup(context.Background(), time.Millisecond, func() { quits++ })
	if quits != 1 || !stalled.stalledWebView() {
		t.Fatalf("a window that never loaded: quits = %d, stalled = %v", quits, stalled.stalledWebView())
	}

	loaded := &InstallerUI{}
	loaded.domReady()
	loaded.watchWebViewStartup(context.Background(), time.Millisecond, func() { quits++ })
	if quits != 1 || loaded.stalledWebView() {
		t.Fatal("the watchdog closed a window that had loaded")
	}

	running := &InstallerUI{operationStarted: true}
	running.watchWebViewStartup(context.Background(), time.Millisecond, func() { quits++ })
	if quits != 1 {
		t.Fatal("the watchdog closed a window during an operation")
	}

	closed, cancel := context.WithCancel(context.Background())
	cancel()
	(&InstallerUI{}).watchWebViewStartup(closed, time.Hour, func() { quits++ })
	if quits != 1 {
		t.Fatal("the watchdog fired after the window closed")
	}
}

func TestOutputStillReadFailsOnceThePipeReaderIsGone(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	go func() { _, _ = io.Copy(io.Discard, reader) }()
	if !outputStillRead(writer) {
		t.Fatal("a pipe with a reader was reported as abandoned")
	}
	brokenReader, brokenWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = brokenWriter.Close() }()
	_ = brokenReader.Close()
	if outputStillRead(brokenWriter) {
		t.Fatal("a pipe without a reader was reported as read")
	}
}
