//go:build windows

package tray

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/PrinterMS/printerms-agent/internal/installtoken"
	"github.com/PrinterMS/printerms-agent/internal/publicstatus"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
)

type system struct {
	programData string
}

func newSystem() (system, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return system{}, err
	}
	return system{programData: filepath.Clean(programData)}, nil
}

func (s system) snapshot() Snapshot {
	if preview, ok := previewSnapshot(); ok {
		return preview
	}
	snapshot := Snapshot{Service: queryService(), Now: time.Now()}
	if status, err := readStatus(windowslayout.StatusFile(s.programData)); err == nil {
		snapshot.Status = &status
	}
	return snapshot
}

// ADR-0121
func readStatus(path string) (publicstatus.Status, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return publicstatus.Status{}, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return publicstatus.Status{}, err
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close() //nolint:errcheck // read-only handle
	raw, err := io.ReadAll(io.LimitReader(file, publicstatus.MaxBytes+1))
	if err != nil {
		return publicstatus.Status{}, err
	}
	return publicstatus.Decode(raw)
}

// ADR-0121
func queryService() ServiceState {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return ServiceUnknown
	}
	defer windows.CloseServiceHandle(manager) //nolint:errcheck // read-only handle
	name, err := windows.UTF16PtrFromString(windowslayout.CollectorServiceName)
	if err != nil {
		return ServiceUnknown
	}
	service, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ServiceNotInstalled
	}
	if err != nil {
		return ServiceUnknown
	}
	defer windows.CloseServiceHandle(service) //nolint:errcheck // read-only handle
	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(service, &status); err != nil {
		return ServiceUnknown
	}
	switch status.CurrentState {
	case windows.SERVICE_RUNNING:
		return ServiceRunning
	case windows.SERVICE_START_PENDING, windows.SERVICE_CONTINUE_PENDING:
		return ServiceStarting
	case windows.SERVICE_STOP_PENDING, windows.SERVICE_PAUSE_PENDING:
		return ServiceStopping
	case windows.SERVICE_STOPPED, windows.SERVICE_PAUSED:
		return ServiceStopped
	}
	return ServiceUnknown
}

func requestCheck() error {
	name, err := windows.UTF16PtrFromString(publicstatus.CheckNowEventName)
	if err != nil {
		return err
	}
	event, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event) //nolint:errcheck // short-lived handle
	return windows.SetEvent(event)
}

func statusShortcut() string {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return ""
	}
	path := filepath.Join(programs, installtoken.StatusShortcutFileName)
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return path
}

func (s system) maintenanceProgram() string {
	path := windowslayout.MaintenancePath(s.programData)
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return path
}

func shellOpen(owner win.HWND, path string) error {
	return shellExecute(owner, "open", path, "")
}

// ADR-0121
func runElevated(owner win.HWND, path, arguments string) error {
	return shellExecute(owner, "runas", path, arguments)
}

func shellExecute(owner win.HWND, verb, path, arguments string) error {
	verbPointer, err := windows.UTF16PtrFromString(verb)
	if err != nil {
		return err
	}
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	var argumentsPointer *uint16
	if arguments != "" {
		if argumentsPointer, err = windows.UTF16PtrFromString(arguments); err != nil {
			return err
		}
	}
	return windows.ShellExecute(windows.Handle(owner), verbPointer, pathPointer, argumentsPointer, nil, windows.SW_SHOWNORMAL)
}

func copyText(owner win.HWND, text string) error {
	clipboard, err := win.OpenClipboard(owner)
	if err != nil {
		return err
	}
	defer clipboard.CloseClipboard() //nolint:errcheck // nothing to recover
	if err := clipboard.EmptyClipboard(); err != nil {
		return err
	}
	units := utf16.Encode([]rune(text + "\x00"))
	data := unsafe.Slice((*byte)(unsafe.Pointer(&units[0])), len(units)*2)
	return clipboard.SetClipboardData(co.CF_UNICODETEXT, data)
}

func hungarianUI() bool {
	languages, err := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	if err != nil || len(languages) == 0 {
		return false
	}
	return strings.HasPrefix(strings.ToLower(languages[0]), "hu")
}

// ADR-0121
func darkTaskbar() bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return true
	}
	defer key.Close() //nolint:errcheck // read-only key
	light, _, err := key.GetIntegerValue("SystemUsesLightTheme")
	return err != nil || light == 0
}

func computerName() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	return name
}

func singleInstance() (release func(), ok bool) {
	name, err := windows.UTF16PtrFromString(`Local\PrinterMS-Agent-Tray`)
	if err != nil {
		return nil, false
	}
	mutex, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		_ = windows.CloseHandle(mutex)
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	return func() { _ = windows.CloseHandle(mutex) }, true
}
