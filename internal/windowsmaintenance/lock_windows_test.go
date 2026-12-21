//go:build windows

package windowsmaintenance

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const inheritedLockChildEnvironment = "PRINTERMS_TEST_INHERITED_MAINTENANCE_LOCK"

func TestMachineLockRemainsHeldByChildProcess(t *testing.T) {
	if runInheritedLockChild() {
		return
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("maintenance-lock inheritance requires an elevated Windows test token")
	}

	releaseParentLock, childLockHandle, err := AcquireMachineLockForChildProcess()
	if err != nil {
		t.Fatal(err)
	}
	defer releaseParentLock()

	child, childInput, childOutput := startInheritedLockChild(t, childLockHandle)
	childExited := false
	defer func() {
		_ = childInput.Close()
		if !childExited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	waitForInheritedLockChild(t, childOutput)

	releaseParentLock()
	requireMachineLockHeld(t)

	if err := childInput.Close(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	childExited = true

	afterChildRelease, err := AcquireMachineLock()
	if err != nil {
		t.Fatalf("maintenance lock remained held after the child exited: %v", err)
	}
	afterChildRelease()
}

func runInheritedLockChild() bool {
	if os.Getenv(inheritedLockChildEnvironment) != "1" {
		return false
	}
	_, _ = fmt.Fprintln(os.Stdout, "ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return true
}

func startInheritedLockChild(t *testing.T, childLockHandle windows.Handle) (*exec.Cmd, io.WriteCloser, io.Reader) {
	t.Helper()
	child := exec.Command(os.Args[0], "-test.run=^TestMachineLockRemainsHeldByChildProcess$")
	child.Env = append(os.Environ(), inheritedLockChildEnvironment+"=1")
	child.SysProcAttr = &syscall.SysProcAttr{
		AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(childLockHandle)},
	}
	childInput, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	childOutput, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	return child, childInput, childOutput
}

func waitForInheritedLockChild(t *testing.T, childOutput io.Reader) {
	t.Helper()
	ready := make(chan error, 1)
	go func() {
		line, readErr := bufio.NewReader(childOutput).ReadString('\n')
		if readErr == nil && strings.TrimSpace(line) != "ready" {
			readErr = fmt.Errorf("unexpected child readiness message %q", strings.TrimSpace(line))
		}
		ready <- readErr
	}()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("inherited-lock child did not become ready")
	}
}

func requireMachineLockHeld(t *testing.T) {
	t.Helper()
	competingRelease, competingErr := AcquireMachineLock()
	if competingErr == nil {
		competingRelease()
		t.Error("maintenance lock became available while the child was still running")
	} else if !strings.Contains(competingErr.Error(), "another PrinterMS maintenance operation") {
		t.Errorf("competing maintenance lock returned an unexpected error: %v", competingErr)
	}
}
