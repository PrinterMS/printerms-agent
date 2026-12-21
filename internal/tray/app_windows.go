//go:build windows

package tray

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/win"
	"github.com/rodrigocfd/windigo/x/cosh"
	"github.com/rodrigocfd/windigo/x/winsh"
	"golang.org/x/sys/windows"
)

const (
	className      = "PrinterMSAgentTray"
	iconID         = 1
	callbackMsg    = co.WM_APP + 1
	refreshTimer   = 1
	followUpTimer  = 2
	refreshEvery   = 15_000
	followUpDelay  = 5_000
	followUpRounds = 4
)

const (
	commandCheckNow uint16 = iota + 100
	commandOpenStatusPage
	commandCopyStatus
	commandRestartService
	commandMaintenance
	commandExit
	commandApproveUpdate
	commandInfo
)

type app struct {
	system    system
	presenter Presenter
	notifier  *Notifier
	computer  string

	hwnd           win.HWND
	taskbarCreated co.WM
	icons          map[Level]win.HICON
	iconDark       bool
	added          bool
	view           View
	snapshot       Snapshot
	followUps      int

	executable     string
	executableInfo os.FileInfo
	release        func()
}

var current *app

func Run() int {
	if action, ok := ParseElevatedAction(os.Args[1:]); ok {
		return runElevatedAction(action)
	}
	runtime.LockOSThread()
	releaseMutex, first := singleInstance()
	if !first {
		return 0
	}
	release := sync.OnceFunc(releaseMutex)
	defer release()
	sys, err := newSystem()
	if err != nil {
		return 1
	}
	presenter := NewPresenter(Language(hungarianUI()))
	current = &app{system: sys, presenter: presenter, notifier: NewNotifier(presenter), computer: computerName(), icons: map[Level]win.HICON{}, release: release}
	if executable, err := os.Executable(); err == nil {
		if info, err := os.Stat(executable); err == nil {
			current.executable, current.executableInfo = executable, info
		}
	}
	if err := current.createWindow(); err != nil {
		return 1
	}
	defer current.destroyIcons()
	current.refresh()
	_ = current.hwnd.SetTimer(refreshTimer, refreshEvery)
	var message win.MSG
	for {
		result, err := win.GetMessage(&message, 0, 0, 0)
		if err != nil {
			return 1
		}
		if result == 0 {
			return 0
		}
		win.TranslateMessage(&message)
		win.DispatchMessage(&message)
	}
}

// ADR-0121
func (a *app) createWindow() error {
	instance, err := win.GetModuleHandle("")
	if err != nil {
		return err
	}
	var class win.WNDCLASSEX
	class.SetCbSize()
	class.LpfnWndProc = syscall.NewCallback(windowProcedure)
	class.HInstance = instance
	name, err := windows.UTF16PtrFromString(className)
	if err != nil {
		return err
	}
	class.LpszClassName = name
	if _, err := win.RegisterClassEx(&class); err != nil {
		return err
	}
	hwnd, err := win.CreateWindowEx(co.WS_EX_TOOLWINDOW, win.ClassNameStr(className), "PrinterMS Agent",
		co.WS_OVERLAPPED, win.POINT{}, win.SIZE{}, 0, 0, instance, 0)
	if err != nil {
		return err
	}
	a.hwnd = hwnd
	if message, err := win.RegisterWindowMessage("TaskbarCreated"); err == nil {
		a.taskbarCreated = message
	}
	return nil
}

func windowProcedure(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	a := current
	msg := co.WM(message)
	if a == nil || a.hwnd == 0 {
		return win.HWND(hwnd).DefWindowProc(msg, win.WPARAM(wParam), win.LPARAM(lParam))
	}
	switch {
	case msg == callbackMsg:
		switch co.WM(win.LPARAM(lParam).LoWord()) {
		case co.WM_LBUTTONUP, co.WM_RBUTTONUP, co.WM_CONTEXTMENU:
			a.refresh()
			a.showMenu()
		}
		return 0
	case msg == co.WM_TIMER:
		a.onTimer(int(wParam))
		return 0
	case a.taskbarCreated != 0 && msg == a.taskbarCreated:
		a.added = false
		a.refresh()
		return 0
	case msg == co.WM_WININICHANGE, msg == co.WM_DISPLAYCHANGE, msg == co.WM_DPICHANGED:
		a.destroyIcons()
		a.refresh()
	case msg == co.WM_ENDSESSION && wParam != 0, msg == co.WM_DESTROY:
		a.removeIcon()
		win.PostQuitMessage(0)
		return 0
	}
	return win.HWND(hwnd).DefWindowProc(msg, win.WPARAM(wParam), win.LPARAM(lParam))
}

func (a *app) onTimer(id int) {
	if id == followUpTimer {
		a.followUps--
		if a.followUps <= 0 {
			_ = a.hwnd.KillTimer(followUpTimer)
		}
	}
	a.refresh()
}

func (a *app) refresh() {
	a.snapshot = a.system.snapshot()
	if a.followInstallation() {
		return
	}
	a.view = a.presenter.View(a.snapshot, a.computer)
	a.updateIcon()
	if notice, ok := a.notifier.Observe(a.snapshot); ok {
		a.notify(notice.Title, notice.Body, notice.Level)
	}
}

// ADR-0121
func (a *app) followInstallation() bool {
	if a.executableInfo == nil {
		return false
	}
	info, err := os.Stat(a.executable)
	switch {
	case err != nil && a.snapshot.Service == ServiceNotInstalled:
		a.close()
		return true
	case err == nil && !os.SameFile(info, a.executableInfo):
		a.release()
		if startErr := exec.Command(a.executable).Start(); startErr != nil { //nolint:gosec // the tray's own path
			return false
		}
		a.close()
		return true
	}
	return false
}

func (a *app) close() {
	a.removeIcon()
	_ = a.hwnd.DestroyWindow()
}

func (a *app) updateIcon() {
	dark := darkTaskbar()
	if a.icons[a.view.Level] == 0 || dark != a.iconDark {
		if dark != a.iconDark {
			a.destroyIcons()
		}
		a.iconDark = dark
		a.icons[a.view.Level] = loadIcon(a.view.Level, dark)
	}
	data := a.iconData()
	data.UFlags = cosh.NIF_MESSAGE | cosh.NIF_ICON | cosh.NIF_TIP | cosh.NIF_SHOWTIP
	data.UCallbackMessage = callbackMsg
	data.HIcon = a.icons[a.view.Level]
	data.SetSzTip(a.view.Tooltip)
	if !a.added || winsh.Shell_NotifyIcon(cosh.NIM_MODIFY, &data) != nil {
		a.added = winsh.Shell_NotifyIcon(cosh.NIM_ADD, &data) == nil
	}
}

func (a *app) iconData() winsh.NOTIFYICONDATA {
	var data winsh.NOTIFYICONDATA
	data.SetCbSize()
	data.HWnd = a.hwnd
	data.UID = iconID
	return data
}

func loadIcon(level Level, dark bool) win.HICON {
	images, err := StateIcons(level, dark)
	if err != nil || len(images) == 0 {
		return 0
	}
	size := int(win.GetSystemMetrics(co.SM_CXSMICON))
	if size <= 0 {
		size = 16
	}
	image := BestIcon(images, size)
	icon, err := win.CreateIconFromResourceEx(image.PNG, 0x00030000, win.SIZE{Cx: int32(size), Cy: int32(size)}, co.LR_DEFAULTCOLOR)
	if err != nil {
		return 0
	}
	return icon
}

func (a *app) destroyIcons() {
	for level, icon := range a.icons {
		if icon != 0 {
			_ = icon.DestroyIcon()
		}
		delete(a.icons, level)
	}
}

func (a *app) removeIcon() {
	if !a.added {
		return
	}
	data := a.iconData()
	_ = winsh.Shell_NotifyIcon(cosh.NIM_DELETE, &data)
	a.added = false
}

func (a *app) notify(title, body string, level Level) {
	if !a.added {
		return
	}
	data := a.iconData()
	data.UFlags = cosh.NIF_INFO
	data.SetSzInfoTitle(truncateRunes(title, 63))
	data.SetSzInfo(truncateRunes(body, 255))
	data.DwInfoFlags = cosh.NIIF_INFO | cosh.NIIF_RESPECT_QUIET_TIME
	switch level {
	case LevelNeutral:
		data.DwInfoFlags = cosh.NIIF_NONE | cosh.NIIF_NOSOUND | cosh.NIIF_RESPECT_QUIET_TIME
	case LevelWarning:
		data.DwInfoFlags = cosh.NIIF_WARNING | cosh.NIIF_RESPECT_QUIET_TIME
	case LevelError:
		data.DwInfoFlags = cosh.NIIF_ERROR | cosh.NIIF_RESPECT_QUIET_TIME
	}
	_ = winsh.Shell_NotifyIcon(cosh.NIM_MODIFY, &data)
}

// ADR-0121
func (a *app) showMenu() {
	if !a.added {
		return
	}
	menu, err := win.CreatePopupMenu()
	if err != nil {
		return
	}
	defer menu.DestroyMenu() //nolint:errcheck // menu is rebuilt on every click
	labels := a.presenter.Labels()
	position := 0
	add := func(id uint16, text string, enabled bool) {
		var item win.MENUITEMINFO
		item.SetCbSize()
		item.FMask = co.MIIM_ID | co.MIIM_STRING | co.MIIM_STATE | co.MIIM_FTYPE
		item.FType = co.MFT_STRING
		item.WId = uint32(id)
		if !enabled {
			item.FState = co.MFS_DISABLED
		}
		pointer, err := windows.UTF16PtrFromString(text)
		if err != nil {
			return
		}
		item.DwTypeData = pointer
		if menu.InsertMenuItemByPos(position, &item) == nil {
			position++
		}
	}
	separator := func() {
		var item win.MENUITEMINFO
		item.SetCbSize()
		item.FMask = co.MIIM_FTYPE
		item.FType = co.MFT_SEPARATOR
		if menu.InsertMenuItemByPos(position, &item) == nil {
			position++
		}
	}
	for _, line := range a.view.Info {
		add(commandInfo, line, false)
	}
	separator()
	if a.view.ApproveVersion != "" {
		add(commandApproveUpdate, a.presenter.ApproveLabel(a.view.ApproveVersion), true)
	}
	add(commandCheckNow, labels.CheckNow, a.view.Condition.Running())
	if statusShortcut() != "" {
		add(commandOpenStatusPage, labels.OpenStatusPage, true)
	}
	add(commandCopyStatus, labels.CopyStatus, true)
	separator()
	installed := a.view.Condition != ConditionNotInstalled
	add(commandRestartService, labels.RestartService, installed)
	add(commandMaintenance, labels.Maintenance, installed)
	separator()
	add(commandExit, labels.Exit, true)

	cursor, err := win.GetCursorPos()
	if err != nil {
		return
	}
	a.hwnd.SetForegroundWindow()
	command, _ := menu.TrackPopupMenu(co.TPM_RIGHTBUTTON|co.TPM_RETURNCMD|co.TPM_NONOTIFY, int(cursor.X), int(cursor.Y), a.hwnd)
	_ = a.hwnd.PostMessage(co.WM_NULL, 0, 0)
	a.run(uint16(command))
}

func (a *app) run(command uint16) {
	text := a.presenter.text
	switch command {
	case commandCheckNow:
		if err := requestCheck(); err != nil {
			a.notify(text.NoticeActionFailedTitle, err.Error(), LevelWarning)
			return
		}
		a.notify(text.AgentName, text.NoticeCheckSentBody, LevelNeutral)
		a.followUps = followUpRounds
		_ = a.hwnd.SetTimer(followUpTimer, followUpDelay)
	case commandOpenStatusPage:
		if shortcut := statusShortcut(); shortcut != "" {
			_ = shellOpen(a.hwnd, shortcut)
		}
	case commandCopyStatus:
		if err := copyText(a.hwnd, a.presenter.Report(a.system.snapshot(), a.computer)); err == nil {
			a.notify(text.AgentName, text.NoticeCopiedBody, LevelNeutral)
		}
	case commandRestartService:
		a.runMaintenance(ActionRestart)
		a.followUps = followUpRounds * 2
		_ = a.hwnd.SetTimer(followUpTimer, followUpDelay)
	case commandMaintenance:
		a.runMaintenance(ActionMaintenance)
	case commandApproveUpdate:
		a.approveUpdate(a.view.ApproveVersion)
	case commandExit:
		a.close()
	}
}

func (a *app) runMaintenance(action string) {
	text := a.presenter.text
	if a.executable == "" {
		a.notify(text.NoticeActionFailedTitle, text.NoticeMaintenanceMissingBody, LevelWarning)
		return
	}
	if err := runElevated(a.hwnd, a.executable, ElevatedActionArgument(action)); err != nil && !errors.Is(err, windows.ERROR_CANCELLED) {
		a.notify(text.NoticeActionFailedTitle, err.Error(), LevelWarning)
	}
}

// ADR-0121
func (a *app) approveUpdate(version string) {
	text := a.presenter.text
	if version == "" || a.executable == "" {
		return
	}
	title, body := a.presenter.ApproveConfirmation(version)
	if choice, _ := a.hwnd.MessageBox(body, title, co.MB_ICONQUESTION|co.MB_YESNO|co.MB_DEFBUTTON2); choice != co.ID_YES {
		return
	}
	code, err := runElevatedAndWait(a.hwnd, a.executable, ElevatedActionArgument(ApproveUpdateAction(version)))
	switch {
	case errors.Is(err, windows.ERROR_CANCELLED):
		return
	case err == nil && code == approveExitOK:
		a.notify(text.AgentName, text.NoticeApprovalSentBody, LevelNeutral)
		a.followUps = followUpRounds * 2
		_ = a.hwnd.SetTimer(followUpTimer, followUpDelay)
	case err == nil && code == approveExitStale:
		a.notify(text.NoticeActionFailedTitle, text.NoticeApprovalStaleBody, LevelWarning)
	default:
		a.notify(text.NoticeActionFailedTitle, text.NoticeApprovalFailedBody, LevelWarning)
	}
	a.refresh()
}

// ADR-0121
func runElevatedAction(action string) int {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return 2
	}
	sys, err := newSystem()
	if err != nil {
		return 1
	}
	if version, ok := approvedVersion(action); ok {
		return sys.approveUpdate(version)
	}
	program := sys.maintenanceProgram()
	if program == "" {
		return 1
	}
	command := exec.Command(program, maintenanceArguments(action)...) //nolint:gosec // fixed Known Folder path
	if err := command.Start(); err != nil {
		return 1
	}
	_ = command.Process.Release()
	return 0
}
