//go:build windows

package windowsinstaller

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"unicode/utf16"
	"unsafe"

	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
)

type UIOptions struct {
	Release        ReleaseInfo
	Payload        []byte
	PayloadError   error
	Uninstall      bool
	Quiet          bool
	WebAssets      fs.FS
	RequestedCIDRs []string
	InstallToken   string
	UpdateMode     string
	TrayPayload    []byte
	TrayChoice     string
}

// ADR-0125
func installOptionsFor(options UIOptions) InstallOptions {
	return InstallOptions{
		RequestedCIDRs: options.RequestedCIDRs, UpdateMode: options.UpdateMode, InstallToken: options.InstallToken,
		TrayPayload: options.TrayPayload, TrayChoice: options.TrayChoice,
		StartTray: !options.Quiet || runsForSignedInUser(),
	}
}

type setupWindow struct {
	options UIOptions
	wnd     *ui.Main
	theme   *setupTheme

	sidebar        *ui.Static
	brand          *ui.Static
	sidebarCaption *ui.Static
	stepOne        *ui.Static
	stepTwo        *ui.Static
	stepThree      *ui.Static
	sidebarFooter  *ui.Static
	trustPanel     *ui.Static
	trust          *ui.Static
	heading        *ui.Static
	intro          *ui.Static
	language       *ui.Button
	action         *ui.Button
	remove         *ui.Button
	progress       *ui.ProgressBar
	statusPanel    *ui.Static
	status         *ui.Static
	detail         *ui.Static
	activationCode *ui.Edit
	copyCode       *ui.Button
	copyLog        *ui.Button
	close          *ui.Button

	ctx            context.Context
	cancel         context.CancelFunc
	languageLocked bool
	running        bool
	completed      bool
	upgrade        bool
	lastCode       string
	lastLog        string
	exitCode       int
	errorStatus    bool
	stateMutex     sync.Mutex
}

// ADR-0125
func RunNativeUI(options UIOptions) int {
	if options.Quiet {
		return runQuiet(options)
	}
	window := newSetupWindow(options)
	defer window.theme.close()
	window.wnd.RunAsMain()
	window.stateMutex.Lock()
	defer window.stateMutex.Unlock()
	return window.exitCode
}

func runQuiet(options UIOptions) int {
	ctx := context.Background()
	if options.Uninstall {
		if _, err := Uninstall(ctx, options.Release, nil); err != nil {
			fmt.Fprintln(os.Stderr, RedactSecrets(diagnosticErrorString(err)))
			return 1
		}
		return 0
	}
	if options.PayloadError != nil {
		return 2
	}
	progress := func(update Progress) {
		if update.UserCode != "" {
			_ = deviceauth.WriteSetupCodeBanner(os.Stdout, update.UserCode, update.ExpiresAt)
		}
	}
	activation, stopWatching := consoleBoundActivation(ctx)
	defer stopWatching()
	installOptions := installOptionsFor(options)
	installOptions.ActivationContext = activation
	if _, err := Install(ctx, options.Release, options.Payload, installOptions, progress); err != nil {
		fmt.Fprintln(os.Stderr, RedactSecrets(diagnosticErrorString(err)))
		return 1
	}
	return 0
}

func newSetupWindow(options UIOptions) *setupWindow {
	theme := newSetupTheme()
	wnd := ui.NewMain(
		ui.OptsMain().
			Title(windowTitle(options.Uninstall)).
			Size(ui.Dpi(900, 620)).
			ClassBrush(theme.backgroundBrush),
	)
	sidebar := ui.NewStatic(wnd, ui.OptsStatic().Position(ui.Dpi(0, 0)).Size(ui.Dpi(230, 620)))
	brand := ui.NewStatic(wnd, ui.OptsStatic().Text("PrinterMS").Position(ui.Dpi(32, 34)).Size(ui.Dpi(170, 34)))
	sidebarCaption := ui.NewStatic(wnd, ui.OptsStatic().Text(setupText("ui.brandCaption")).Position(ui.Dpi(32, 73)).Size(ui.Dpi(170, 22)))
	stepOne := ui.NewStatic(wnd, ui.OptsStatic().Text(setupText("setup.securityCheckDetail")).Position(ui.Dpi(32, 152)).Size(ui.Dpi(174, 42)))
	stepTwo := ui.NewStatic(wnd, ui.OptsStatic().Text(setupText("setup.activationAndInstallation")).Position(ui.Dpi(32, 211)).Size(ui.Dpi(174, 42)).CtrlStyle(co.SS_LEFT))
	stepThree := ui.NewStatic(wnd, ui.OptsStatic().Text(setupText("setup.checkingConnectionDetail")).Position(ui.Dpi(32, 270)).Size(ui.Dpi(174, 42)).CtrlStyle(co.SS_LEFT))
	sidebarFooter := ui.NewStatic(wnd, ui.OptsStatic().Text("").Position(ui.Dpi(32, 532)).Size(ui.Dpi(174, 50)).CtrlStyle(co.SS_LEFT))
	language := ui.NewButton(wnd, ui.OptsButton().Text(languageButtonLabel()).Position(ui.Dpi(270, 30)).Width(ui.DpiX(140)).Height(ui.DpiY(32)))
	trustPanel := ui.NewStatic(wnd, ui.OptsStatic().Position(ui.Dpi(534, 30)).Size(ui.Dpi(330, 32)))
	trust := ui.NewStatic(wnd, ui.OptsStatic().Text(trustText(options.Release)).Position(ui.Dpi(546, 37)).Size(ui.Dpi(306, 20)).CtrlStyle(co.SS_CENTER))
	heading := ui.NewStatic(wnd, ui.OptsStatic().Text(headingText(options.Uninstall, false)).Position(ui.Dpi(270, 86)).Size(ui.Dpi(594, 38)))
	intro := ui.NewStatic(wnd, ui.OptsStatic().Text(introText(options, false)).Position(ui.Dpi(270, 136)).Size(ui.Dpi(594, 55)).CtrlStyle(co.SS_LEFT))
	action := ui.NewButton(wnd, ui.OptsButton().Text(actionText(options.Uninstall)).Position(ui.Dpi(654, 349)).Width(ui.DpiX(210)).Height(ui.DpiY(42)))
	remove := ui.NewButton(wnd, ui.OptsButton().Text(setupText("setup.uninstall")).Position(ui.Dpi(507, 349)).Width(ui.DpiX(135)).Height(ui.DpiY(42)).WndStyle(co.WS_CHILD|co.WS_TABSTOP))
	progress := ui.NewProgressBar(wnd, ui.OptsProgressBar().Position(ui.Dpi(270, 411)).Size(ui.Dpi(594, 10)).Range(0, 100))
	statusPanel := ui.NewStatic(wnd, ui.OptsStatic().Position(ui.Dpi(270, 438)).Size(ui.Dpi(594, 94)))
	status := ui.NewStatic(wnd, ui.OptsStatic().Text(setupText("setup.ready")).Position(ui.Dpi(290, 453)).Size(ui.Dpi(554, 24)))
	detail := ui.NewStatic(wnd, ui.OptsStatic().Text("").Position(ui.Dpi(290, 485)).Size(ui.Dpi(554, 36)).CtrlStyle(co.SS_LEFT))
	activationCode := ui.NewEdit(wnd, ui.OptsEdit().Position(ui.Dpi(270, 349)).Width(ui.DpiX(220)).Height(ui.DpiY(42)).CtrlStyle(co.ES_CENTER|co.ES_READONLY).WndStyle(co.WS_CHILD|co.WS_TABSTOP))
	copyCode := ui.NewButton(wnd, ui.OptsButton().Text(setupText("setup.copyCode")).Position(ui.Dpi(502, 349)).Width(ui.DpiX(150)).Height(ui.DpiY(42)).WndStyle(co.WS_CHILD|co.WS_TABSTOP))
	copyLog := ui.NewButton(wnd, ui.OptsButton().Text(setupText("setup.copyLogLocation")).Position(ui.Dpi(270, 554)).Width(ui.DpiX(185)).Height(ui.DpiY(38)).WndStyle(co.WS_CHILD|co.WS_TABSTOP))
	closeButton := ui.NewButton(wnd, ui.OptsButton().Text(setupText("setup.close")).Position(ui.Dpi(724, 554)).Width(ui.DpiX(140)).Height(ui.DpiY(38)).WndStyle(co.WS_CHILD|co.WS_TABSTOP))

	window := &setupWindow{
		options: options, wnd: wnd, theme: theme, sidebar: sidebar, brand: brand, sidebarCaption: sidebarCaption,
		stepOne: stepOne, stepTwo: stepTwo, stepThree: stepThree, sidebarFooter: sidebarFooter,
		trustPanel: trustPanel, trust: trust, heading: heading, intro: intro,
		action: action, language: language,
		remove: remove, progress: progress, statusPanel: statusPanel, status: status, detail: detail, activationCode: activationCode,
		copyCode: copyCode, copyLog: copyLog, close: closeButton, ctx: context.Background(), cancel: func() {},
	}
	window.theme.registerEvents(window)
	window.registerEvents()
	return window
}

func windowTitle(uninstall bool) string {
	if uninstall {
		return setupText("setup.removePrinterMSAgent")
	}
	return setupText("setup.installPrinterMSAgent")
}

func trustText(release ReleaseInfo) string {
	if release.Development {
		return setupText("setup.developmentBuildNotForCustomerInstallations")
	}
	if release.Channel == ReleaseChannelStaging {
		return setupText("setup.stagingForTestEnvironmentsOnly")
	}
	return ""
}

func headingText(uninstall, upgrade bool) string {
	switch {
	case uninstall:
		return setupText("setup.removeThePrinterMSAgent")
	case upgrade:
		return setupText("ui.maintenanceTitle")
	}
	return setupText("ui.installTitle")
}

func introText(options UIOptions, upgrade bool) string {
	switch {
	case options.Uninstall:
		return setupText("ui.removalIntroduction")
	case upgrade:
		return setupText("ui.settingsPreserved")
	case options.InstallToken != "":
		return setupText("setup.thisInstallerConnectsTheAgentAutomatically")
	}
	return setupText("setup.duringInstallationYouReceiveAnActivationCodeToEnter")
}

func readyText(uninstall, upgrade bool) string {
	switch {
	case uninstall:
		return setupText("setup.readyToUninstall")
	case upgrade:
		return setupText("ui.existingInstallation")
	}
	return setupText("ui.readyToInstall")
}

func (w *setupWindow) applyIntroTexts() {
	_ = w.heading.Hwnd().SetWindowText(headingText(w.options.Uninstall, w.upgrade))
	_ = w.intro.Hwnd().SetWindowText(introText(w.options, w.upgrade))
	trust := trustText(w.options.Release)
	_ = w.trust.Hwnd().SetWindowText(trust)
	show := co.SW_SHOW
	if trust == "" {
		show = co.SW_HIDE
	}
	w.trustPanel.Hwnd().ShowWindow(show)
	w.trust.Hwnd().ShowWindow(show)
	w.sidebarFooter.Hwnd().ShowWindow(co.SW_HIDE)
	if w.options.PayloadError != nil && !w.options.Uninstall {
		w.setStatus(setupText("setup.theInstallationPackageIsIncomplete"), setupText("setup.downloadTheOfficialPrinterMSInstallerAgainPMSI000"), true)
		return
	}
	w.setStatus(readyText(w.options.Uninstall, w.upgrade), "", false)
}

func actionText(uninstall bool) string {
	if uninstall {
		return setupText("setup.uninstall")
	}
	return setupText("setup.startInstallation")
}

func languageButtonLabel() string {
	return displaylanguage.Name(displaylanguage.Next(displaylanguage.Current()))
}

func (w *setupWindow) refreshInitialLanguage() {
	w.language.SetText(languageButtonLabel())
	_ = w.sidebarCaption.Hwnd().SetWindowText(setupText("ui.brandCaption"))
	_ = w.wnd.Hwnd().SetWindowText(windowTitle(w.options.Uninstall))
	w.action.SetText(actionText(w.options.Uninstall))
	w.remove.SetText(setupText("setup.uninstall"))
	w.copyCode.SetText(setupText("setup.copyCode"))
	w.copyLog.SetText(setupText("setup.copyLogLocation"))
	w.close.SetText(setupText("setup.close"))
	w.applyIntroTexts()
	if w.upgrade {
		w.action.SetText(upgradeActionText(w.options.Release))
		_ = w.wnd.Hwnd().SetWindowText(setupText("setup.printermsAgentMaintenance"))
	}
	if w.options.PayloadError != nil && !w.options.Uninstall {
		w.setStatus(setupText("setup.theInstallationPackageIsIncomplete"), setupText("setup.downloadTheOfficialPrinterMSInstallerAgainPMSI000"), true)
	}
	w.theme.updateSteps(w, StagePreflight)
}

func (w *setupWindow) registerEvents() {
	w.language.On().BnClicked(func() {
		w.stateMutex.Lock()
		locked := w.languageLocked
		w.stateMutex.Unlock()
		if locked {
			return
		}
		selected := displaylanguage.Next(displaylanguage.Current())
		if err := os.Setenv("PRINTERMS_LANGUAGE", string(selected)); err != nil {
			w.setStatus(setupText("ui.languageSaveFailed"), "", true)
			return
		}
		w.refreshInitialLanguage()
	})
	w.wnd.On().WmCreate(func(ui.WmCreate) int {
		setWindowIconIfAvailable(w.wnd.Hwnd())
		w.theme.apply(w)
		w.theme.updateSteps(w, StagePreflight)
		w.applyIntroTexts()
		if w.options.Uninstall {
			w.remove.Hwnd().ShowWindow(co.SW_HIDE)
		}
		if w.options.PayloadError != nil && !w.options.Uninstall {
			w.action.Hwnd().EnableWindow(false)
			w.setStatus(setupText("setup.theInstallationPackageIsIncomplete"), setupText("setup.downloadTheOfficialPrinterMSInstallerAgainPMSI000"), true)
		}
		if !w.options.Uninstall && CanUpgrade(w.options.Release) {
			w.upgrade = true
			w.theme.updateSteps(w, StagePreflight)
			w.applyIntroTexts()
			w.action.SetText(upgradeActionText(w.options.Release))
			_ = w.wnd.Hwnd().SetWindowText(setupText("setup.printermsAgentMaintenance"))
			w.remove.Hwnd().ShowWindow(co.SW_SHOW)
			if installed, newer := InstalledNewer(w.options.Release); newer {
				w.action.Hwnd().EnableWindow(false)
				w.setStatus(setupText("setup.update"), fmt.Sprintf(setupText("setup.theInstalledAgentIsNewerThanThisProgram"), installed), true)
			}
		}
		return 0
	})
	w.action.On().BnClicked(func() { w.start() })
	w.remove.On().BnClicked(func() {
		choice, _ := w.wnd.Hwnd().MessageBox(
			setupText("setup.removeThePrinterMSAgentFromThisComputerVerifiedActive"),
			setupText("setup.removePrinterMSAgent"),
			co.MB_ICONWARNING|co.MB_YESNO|co.MB_DEFBUTTON2,
		)
		if choice != co.ID_YES {
			return
		}
		relaunched, relaunchErr := RelaunchProtectedUninstaller(w.options.Release, false)
		if relaunchErr != nil {
			w.setStatus(setupText("setup.theProtectedUninstallerCouldNotBeStarted"), RedactSecrets(relaunchErr.Error())+setupText("setup.useWindowsSettingsApps"), true)
			return
		}
		if relaunched {
			w.stateMutex.Lock()
			w.completed = true
			w.exitCode = 0
			w.stateMutex.Unlock()
			_ = w.wnd.Hwnd().DestroyWindow()
			return
		}
		w.options.Uninstall = true
		w.theme.updateSteps(w, StagePreflight)
		w.remove.Hwnd().ShowWindow(co.SW_HIDE)
		w.action.SetText(setupText("setup.uninstall"))
		w.upgrade = false
		w.applyIntroTexts()
		_ = w.wnd.Hwnd().SetWindowText(windowTitle(true))
		w.start()
	})
	w.copyCode.On().BnClicked(func() {
		if w.lastCode != "" {
			_ = copyUnicodeText(w.wnd.Hwnd(), w.lastCode)
			w.copyCode.SetText(setupText("setup.copied"))
		}
	})
	w.copyLog.On().BnClicked(func() {
		if w.lastLog != "" {
			_ = copyUnicodeText(w.wnd.Hwnd(), w.lastLog)
			w.copyLog.SetText(setupText("setup.logLocationCopied"))
		}
	})
	w.close.On().BnClicked(func() { _ = w.wnd.Hwnd().DestroyWindow() })
	w.wnd.On().WmClose(func() {
		w.stateMutex.Lock()
		running := w.running
		w.stateMutex.Unlock()
		if running {
			choice, _ := w.wnd.Hwnd().MessageBox(
				setupText("setup.theOperationIsStillRunningDoYouWantTo"),
				setupText("setup.agentName"),
				co.MB_ICONWARNING|co.MB_YESNO|co.MB_DEFBUTTON2,
			)
			if choice != co.ID_YES {
				return
			}
			w.cancel()
			w.setStatus(setupText("setup.cancelling"), setupText("setup.safelyStoppingTheOperationAndRestoringAnyPreviousState"), false)
			return
		}
		_ = w.wnd.Hwnd().DestroyWindow()
	})
}

// ADR-0125
func setWindowIconIfAvailable(window win.HWND) {
	module, err := win.GetModuleHandle("")
	if err != nil {
		return
	}
	for _, resourceID := range []uint16{2, 1} {
		icon, loadErr := module.LoadIcon(win.IconResId(resourceID))
		if loadErr != nil {
			continue
		}
		_, _ = window.SendMessage(co.WM_SETICON, win.WPARAM(co.ICON_SZ_BIG), win.LPARAM(icon))
		_, _ = window.SendMessage(co.WM_SETICON, win.WPARAM(co.ICON_SZ_SMALL), win.LPARAM(icon))
		return
	}
}

func (w *setupWindow) start() {
	w.stateMutex.Lock()
	if w.running {
		w.stateMutex.Unlock()
		return
	}
	w.running = true
	w.languageLocked = true
	w.exitCode = 1
	w.ctx, w.cancel = context.WithCancel(context.Background())
	operationContext := w.ctx
	cancelOperation := w.cancel
	w.stateMutex.Unlock()
	w.language.Hwnd().EnableWindow(false)
	w.action.Hwnd().EnableWindow(false)
	w.remove.Hwnd().ShowWindow(co.SW_HIDE)
	w.progress.SetMarquee(true)
	w.setStatus(setupText("setup.preparing"), setupText("setup.setupIsCheckingLocalSecurityRequirements"), false)
	w.theme.updateSteps(w, StagePreflight)

	go func() {
		defer cancelOperation()
		var result Result
		var err error
		if w.options.Uninstall {
			result, err = Uninstall(operationContext, w.options.Release, w.onProgress)
		} else {
			result, err = Install(operationContext, w.options.Release, w.options.Payload, installOptionsFor(w.options), w.onProgress)
		}
		w.wnd.UiThread(func() {
			w.stateMutex.Lock()
			w.running = false
			w.lastLog = result.LogPath
			if err == nil {
				w.completed = true
				w.exitCode = 0
			}
			w.stateMutex.Unlock()
			w.progress.SetMarquee(false)
			if result.LogPath != "" {
				w.copyLog.Hwnd().ShowWindow(co.SW_SHOW)
			}
			w.close.Hwnd().ShowWindow(co.SW_SHOW)
			if err != nil {
				w.progress.SetState(co.PBST_ERROR)
				w.setStatus(setupText("setup.theOperationDidNotComplete"), RedactSecrets(err.Error())+setupText("setup.copyTheLogLocationForDetails"), true)
				if w.options.Uninstall {
					w.action.SetText(setupText("setup.retry"))
					w.action.Hwnd().ShowWindow(co.SW_SHOW)
					w.action.Hwnd().EnableWindow(true)
				} else {
					w.upgrade = false
					w.activationCode.Hwnd().ShowWindow(co.SW_HIDE)
					w.copyCode.Hwnd().ShowWindow(co.SW_HIDE)
					w.action.SetText(setupText("setup.retry"))
					w.action.Hwnd().ShowWindow(co.SW_SHOW)
					w.action.Hwnd().EnableWindow(true)
				}
				return
			}
			w.progress.SetPos(100)
			w.progress.SetState(co.PBST_NORMAL)
		})
	}()
}

func (w *setupWindow) onProgress(update Progress) {
	w.wnd.UiThread(func() {
		w.progress.SetMarquee(false)
		w.progress.SetPos(update.Percent)
		w.setStatus(update.Title, update.Detail, false)
		w.theme.updateSteps(w, update.Stage)
		if update.LogPath != "" {
			w.lastLog = update.LogPath
		}
		if update.UserCode != "" {
			w.lastCode = update.UserCode
			w.activationCode.SetText(update.UserCode)
			w.activationCode.Hwnd().ShowWindow(co.SW_SHOW)
			w.copyCode.SetText(setupText("setup.copyCode"))
			w.copyCode.Hwnd().ShowWindow(co.SW_SHOW)
			w.action.Hwnd().ShowWindow(co.SW_HIDE)
		}
		if update.Stage == StageComplete {
			w.activationCode.Hwnd().ShowWindow(co.SW_HIDE)
			w.copyCode.Hwnd().ShowWindow(co.SW_HIDE)
		}
	})
}

func (w *setupWindow) setStatus(title, detail string, isError bool) {
	w.errorStatus = isError
	_ = w.status.Hwnd().SetWindowText(title)
	_ = w.detail.Hwnd().SetWindowText(detail)
	_ = w.status.Hwnd().InvalidateRect(nil, true)
	_ = w.detail.Hwnd().InvalidateRect(nil, true)
	if isError {
		w.progress.SetState(co.PBST_ERROR)
	}
}

func copyUnicodeText(owner win.HWND, value string) error {
	clipboard, err := win.OpenClipboard(owner)
	if err != nil {
		return err
	}
	defer clipboard.CloseClipboard()
	if err := clipboard.EmptyClipboard(); err != nil {
		return err
	}
	encoded := utf16.Encode([]rune(value + "\x00"))
	bytes := unsafe.Slice((*byte)(unsafe.Pointer(&encoded[0])), len(encoded)*2)
	return clipboard.SetClipboardData(co.CF_UNICODETEXT, bytes)
}

func upgradeActionText(release ReleaseInfo) string {
	if IsRepair(release) {
		return setupText("setup.repair")
	}
	return setupText("setup.update")
}
