//go:build windows

package tray

import (
	"errors"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/updateapproval"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
)

const (
	approveExitOK     = 0
	approveExitFailed = 1
	approveExitStale  = 3
)

const approveTimeout = 15 * time.Second

// ADR-0121
func (s system) approveUpdate(version string) int {
	status, err := readStatus(windowslayout.StatusFile(s.programData))
	if err != nil || ApprovableVersion(&status) != version {
		return approveExitStale
	}
	request, err := updateapproval.New(version, time.Now())
	if err != nil {
		return approveExitFailed
	}
	data, err := request.Encode()
	if err != nil {
		return approveExitFailed
	}
	if err := writeInheritingACL(UpdateApprovalRequestFile(s.programData), data); err != nil {
		return approveExitFailed
	}
	_ = requestCheck()
	return approveExitOK
}

// ADR-0121
func writeInheritingACL(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".update-approval-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}

type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	window     uintptr
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instance   uintptr
	idList     uintptr
	class      *uint16
	classKey   uintptr
	hotKey     uint32
	icon       uintptr
	process    windows.Handle
}

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
)

var procShellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

func runElevatedAndWait(owner win.HWND, path, arguments string) (uint32, error) {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return 0, err
	}
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	parameters, err := windows.UTF16PtrFromString(arguments)
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfo{
		mask: seeMaskNoCloseProcess | seeMaskNoAsync, window: uintptr(owner),
		verb: verb, file: file, parameters: parameters, show: windows.SW_HIDE,
	}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, callErr := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); ok == 0 {
		return 0, callErr
	}
	if info.process == 0 {
		return 0, errors.New("the elevated action started no process")
	}
	defer windows.CloseHandle(info.process) //nolint:errcheck // short-lived handle
	event, err := windows.WaitForSingleObject(info.process, uint32(approveTimeout/time.Millisecond))
	if err != nil {
		return 0, err
	}
	if event != windows.WAIT_OBJECT_0 {
		return 0, errors.New("the elevated action did not finish in time")
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return 0, err
	}
	return code, nil
}
