//go:build windows

package windowsinstaller

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ADR-0124
func consoleBoundActivation(ctx context.Context) (context.Context, func()) {
	activation, cancel := context.WithCancel(ctx)
	if !stdoutIsPipe() {
		return activation, cancel
	}
	parent, err := openParentProcess()
	if err != nil {
		return activation, cancel
	}
	stop, err := watchProcessExit(parent, func() {
		if !outputStillRead(os.Stdout) {
			cancel()
		}
	})
	if err != nil {
		_ = windows.CloseHandle(parent)
		return activation, cancel
	}
	return activation, func() {
		stop()
		cancel()
	}
}

func outputStillRead(output io.Writer) bool {
	_, err := output.Write([]byte("\r\n"))
	return err == nil
}

func stdoutIsPipe() bool {
	fileType, err := windows.GetFileType(windows.Handle(os.Stdout.Fd()))
	return err == nil && fileType == windows.FILE_TYPE_PIPE
}

func openParentProcess() (windows.Handle, error) {
	parentID, err := parentProcessID(windows.GetCurrentProcessId())
	if err != nil {
		return 0, err
	}
	parent, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, parentID)
	if err != nil {
		return 0, fmt.Errorf("open parent process %d: %w", parentID, err)
	}
	parentStarted, err := processCreationTime(parent)
	if err == nil {
		var ownStarted windows.Filetime
		ownStarted, err = processCreationTime(windows.CurrentProcess())
		if err == nil && parentStarted.Nanoseconds() > ownStarted.Nanoseconds() {
			err = errors.New("parent process ID was reused")
		}
	}
	if err != nil {
		_ = windows.CloseHandle(parent)
		return 0, err
	}
	return parent, nil
}

func parentProcessID(processID uint32) (uint32, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, fmt.Errorf("process snapshot: %w", err)
	}
	defer func() { _ = windows.CloseHandle(snapshot) }()
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if entry.ProcessID == processID {
			return entry.ParentProcessID, nil
		}
	}
	return 0, fmt.Errorf("process %d is not in the snapshot", processID)
}

func processCreationTime(process windows.Handle) (windows.Filetime, error) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(process, &created, &exited, &kernel, &user); err != nil {
		return windows.Filetime{}, err
	}
	return created, nil
}

func watchProcessExit(process windows.Handle, onExit func()) (func(), error) {
	stopEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		handles := []windows.Handle{process, stopEvent}
		event, waitErr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if waitErr == nil && event == windows.WAIT_OBJECT_0 {
			onExit()
		}
	}()
	return func() {
		_ = windows.SetEvent(stopEvent)
		<-done
		_ = windows.CloseHandle(stopEvent)
		_ = windows.CloseHandle(process)
	}, nil
}

func runsForSignedInUser() bool {
	var session uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session); err != nil || session == 0 {
		return false
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	return !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}
