//go:build windows

package windowsinstaller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/winfs"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	windowsoptions "github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const installerProgressEvent = "printerms:installer-progress"

const setupWindowClass = "PrinterMSSetupWindow"

const webViewDataDirectoryName = "WebView2"

const webViewProfilePrefix = "run-"

const webViewStartupTimeout = 45 * time.Second

// ADR-0127
var webViewOverrideEnvironment = [][2]string{
	{"WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", ""},
	{"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", ""},
	{"WEBVIEW2_USER_DATA_FOLDER", ""},
	{"WEBVIEW2_RELEASE_CHANNEL_PREFERENCE", "0"},
	{"WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER", ""},
}

// ADR-0127
func pinWebViewEnvironment() error {
	for _, variable := range webViewOverrideEnvironment {
		if err := os.Setenv(variable[0], variable[1]); err != nil {
			return fmt.Errorf("pin %s: %w", variable[0], err)
		}
	}
	return nil
}

// ADR-0127
func webViewProfileSDDL(user string) string {
	return "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user + ")"
}

func isWebViewProfileName(name string) bool {
	nonce, found := strings.CutPrefix(name, webViewProfilePrefix)
	return found && validTransactionName(nonce)
}

// ADR-0127
func webViewDataDirectory() (string, error) {
	paths, err := ResolvePaths()
	if err != nil {
		return "", err
	}
	parent := filepath.Join(paths.InstallerRoot, webViewDataDirectoryName)
	if err := createProtectedDirectory(parent, systemAdministratorsDirectorySDDL); err != nil {
		return "", err
	}
	removeStaleWebViewProfiles(parent)
	user, err := currentUserSID()
	if err != nil {
		return "", err
	}
	nonce, err := winfs.RandomNonce(16)
	if err != nil {
		return "", err
	}
	directory := filepath.Join(parent, webViewProfilePrefix+nonce)
	if err := createDirectoryWithSDDL(directory, webViewProfileSDDL(user)); err != nil {
		return "", fmt.Errorf("create WebView2 profile: %w", err)
	}
	return directory, nil
}

// ADR-0127
func removeStaleWebViewProfiles(parent string) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || (!isWebViewProfileName(entry.Name()) && entry.Name() != "EBWebView") {
			continue
		}
		_ = safeRemoveTree(filepath.Join(parent, entry.Name()))
	}
}

func removeWebViewProfile(directory string) {
	for attempt := 0; attempt < 10; attempt++ {
		if err := safeRemoveTree(directory); err == nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func currentUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("read the Setup account: %w", err)
	}
	return user.User.Sid.String(), nil
}

func prepareWebView() (string, error) {
	if err := pinWebViewEnvironment(); err != nil {
		return "", err
	}
	return webViewDataDirectory()
}

type WebUIState struct {
	Language         displaylanguage.Language `json:"language"`
	LanguageLocked   bool                     `json:"languageLocked"`
	Uninstall        bool                     `json:"uninstall"`
	Upgrade          bool                     `json:"upgrade"`
	Repair           bool                     `json:"repair"`
	PayloadError     string                   `json:"payloadError,omitempty"`
	ReleaseChannel   string                   `json:"releaseChannel"`
	Version          string                   `json:"version"`
	Progress         Progress                 `json:"progress"`
	Running          bool                     `json:"running"`
	Completed        bool                     `json:"completed"`
	Failed           bool                     `json:"failed"`
	LogPath          string                   `json:"logPath,omitempty"`
	InstallLinkSetup bool                     `json:"installLinkSetup"`
	InstallLink      *InstallLinkSummary      `json:"installLink,omitempty"`
}

// ADR-0127
type InstallerUI struct {
	options UIOptions

	mu               sync.Mutex
	ctx              context.Context
	cancel           context.CancelFunc
	operationStarted bool
	loaded           bool
	webViewStalled   bool
	state            WebUIState
	exitCode         int
}

func newInstallerUI(installerOptions UIOptions) *InstallerUI {
	upgrade := !installerOptions.Uninstall && CanUpgrade(installerOptions.Release)
	controller := &InstallerUI{
		options: installerOptions,
		state: WebUIState{
			Language:         displaylanguage.Current(),
			Uninstall:        installerOptions.Uninstall,
			Upgrade:          upgrade,
			Repair:           upgrade && IsRepair(installerOptions.Release),
			ReleaseChannel:   installerOptions.Release.Channel,
			Version:          installerOptions.Release.Version,
			InstallLinkSetup: installerOptions.InstallToken != "" && !installerOptions.Uninstall,
			Progress:         Progress{Stage: StagePreflight, Percent: 0, Title: setupText("setup.ready"), Detail: initialWebDetail(installerOptions, upgrade)},
		},
	}
	controller.state.PayloadError = setupBlocker(installerOptions, upgrade)
	return controller
}

func setupBlocker(installerOptions UIOptions, upgrade bool) string {
	if installerOptions.Uninstall {
		return ""
	}
	if requireElevatedWindows10() != nil {
		return setupText("setup.thisComputerDoesNotMeetTheRequirements")
	}
	if installerOptions.PayloadError != nil {
		return setupText("setup.theInstallationPackageIsIncompleteDownloadTheOfficialPrinterMS")
	}
	if upgrade {
		if installed, newer := InstalledNewer(installerOptions.Release); newer {
			return fmt.Sprintf(setupText("setup.theInstalledAgentIsNewerThanThisProgram"), installed)
		}
	}
	return ""
}

func initialWebDetail(installerOptions UIOptions, upgrade bool) string {
	if installerOptions.Uninstall {
		return setupText("setup.theLocalPrinterMSAgentAndActiveDeviceStateWill")
	}
	if installerOptions.PayloadError != nil {
		return setupText("setup.theInstallationPackageIsIncompleteDownloadTheOfficialPrinterMS")
	}
	if upgrade {
		return setupText("setup.theExistingAgentCanBeUpdatedSafelyActivationAnd")
	}
	if installerOptions.InstallToken != "" {
		return setupText("setup.thisInstallerConnectsTheAgentAutomatically")
	}
	return setupText("setup.duringInstallationYouReceiveAnActivationCodeToEnter")
}

func (ui *InstallerUI) startup(ctx context.Context) {
	ui.mu.Lock()
	ui.ctx = ctx
	token, uninstall, release := ui.options.InstallToken, ui.options.Uninstall, ui.options.Release
	ui.mu.Unlock()
	go ui.watchWebViewStartup(ctx, webViewStartupTimeout, func() { wailsruntime.Quit(ctx) })
	if token != "" && !uninstall {
		go ui.loadInstallLink(ctx, release, token)
	}
}

func (ui *InstallerUI) loadInstallLink(ctx context.Context, release ReleaseInfo, token string) {
	summary, ok := fetchInstallLinkSummary(ctx, installLinkAPIFor(release, token), token)
	if !ok {
		return
	}
	ui.mu.Lock()
	ui.state.InstallLink = &summary
	state := ui.state
	ui.mu.Unlock()
	wailsruntime.EventsEmit(ctx, installerProgressEvent, state)
}

func (ui *InstallerUI) domReady() {
	ui.mu.Lock()
	ui.loaded = true
	ui.mu.Unlock()
}

// ADR-0127
func (ui *InstallerUI) watchWebViewStartup(ctx context.Context, timeout time.Duration, quit func()) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	ui.mu.Lock()
	stalled := !ui.loaded && !ui.operationStarted
	if stalled {
		ui.webViewStalled = true
	}
	ui.mu.Unlock()
	if stalled {
		quit()
	}
}

func (ui *InstallerUI) stalledWebView() bool {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	return ui.webViewStalled
}

func (ui *InstallerUI) InitialState() WebUIState {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	return ui.state
}

func (ui *InstallerUI) SetLanguage(value string) (WebUIState, error) {
	language, err := displaylanguage.Parse(value)
	if err != nil || value == "" {
		return WebUIState{}, errors.New(setupText("ui.unsupportedLanguage"))
	}
	ui.mu.Lock()
	if ui.operationStarted {
		ui.mu.Unlock()
		return WebUIState{}, errors.New(setupText("ui.languageFailed"))
	}
	if err := os.Setenv("PRINTERMS_LANGUAGE", string(language)); err != nil {
		ui.mu.Unlock()
		return WebUIState{}, errors.New(setupText("ui.languageSaveFailed"))
	}
	ui.state.Language = language
	ui.state.Progress = Progress{Stage: StagePreflight, Title: setupText("setup.ready"), Detail: initialWebDetail(ui.options, ui.state.Upgrade)}
	ui.state.PayloadError = setupBlocker(ui.options, ui.state.Upgrade)
	state, ctx := ui.state, ui.ctx
	ui.mu.Unlock()
	if ctx != nil {
		wailsruntime.WindowSetTitle(ctx, windowTitle(state.Uninstall))
	}
	return state, nil
}

func (ui *InstallerUI) Start() error {
	ui.mu.Lock()
	if ui.state.Running {
		ui.mu.Unlock()
		return errors.New(setupText("setup.anOperationIsAlreadyRunning"))
	}
	if ui.options.PayloadError != nil && !ui.options.Uninstall {
		ui.mu.Unlock()
		return errors.New(setupText("setup.theInstallationPackageIsIncompleteDetail"))
	}
	if !ui.options.Uninstall && requireElevatedWindows10() != nil {
		ui.mu.Unlock()
		return errors.New(setupText("setup.thisComputerDoesNotMeetTheRequirements"))
	}
	operationContext, cancel := context.WithCancel(context.Background())
	ui.cancel = cancel
	ui.operationStarted = true
	ui.state.LanguageLocked = true
	ui.state.Running = true
	ui.state.Failed = false
	ui.exitCode = 1
	ui.state.Progress = Progress{Stage: StagePreflight, Percent: 2, Title: setupText("setup.preparing"), Detail: setupText("setup.setupIsCheckingLocalSecurityRequirements")}
	ctx := ui.ctx
	state := ui.state
	ui.mu.Unlock()
	wailsruntime.EventsEmit(ctx, installerProgressEvent, state)

	go ui.run(operationContext)
	return nil
}

// ADR-0127
func (ui *InstallerUI) StartUninstall() error {
	ui.mu.Lock()
	if ui.state.Running || ui.operationStarted {
		ui.mu.Unlock()
		return errors.New(setupText("setup.anOperationIsAlreadyRunning"))
	}
	release := ui.options.Release
	ui.mu.Unlock()

	relaunched, err := RelaunchProtectedUninstaller(release, false)
	if err != nil {
		return fmt.Errorf(setupText("setup.theProtectedUninstallerCouldNotBeStartedS"), RedactSecrets(err.Error()))
	}
	if relaunched {
		ui.mu.Lock()
		ui.operationStarted = true
		ui.state.LanguageLocked = true
		ui.state.Completed = true
		ui.exitCode = 0
		ctx := ui.ctx
		ui.mu.Unlock()
		wailsruntime.Quit(ctx)
		return nil
	}

	ui.mu.Lock()
	ui.options.Uninstall = true
	ui.state.Uninstall = true
	ui.state.Upgrade = false
	ui.state.Progress = Progress{
		Stage:   StagePreflight,
		Percent: 0,
		Title:   setupText("setup.readyToUninstall"),
		Detail:  setupText("setup.theServiceProgramAndActiveLocalDeviceStateWill"),
	}
	ui.mu.Unlock()
	return ui.Start()
}

func (ui *InstallerUI) run(ctx context.Context) {
	defer func() {
		ui.mu.Lock()
		if ui.cancel != nil {
			ui.cancel()
		}
		ui.cancel = nil
		ui.mu.Unlock()
	}()
	var result Result
	var err error
	if ui.options.Uninstall {
		result, err = Uninstall(ctx, ui.options.Release, ui.onProgress)
	} else {
		result, err = Install(ctx, ui.options.Release, ui.options.Payload, installOptionsFor(ui.options), ui.onProgress)
	}

	ui.mu.Lock()
	ui.state.Running = false
	ui.state.LogPath = result.LogPath
	if err != nil {
		ui.state.Failed = true
		ui.state.Progress.Title = setupText("setup.theOperationDidNotComplete")
		ui.state.Progress.Detail = RedactSecrets(err.Error()) + setupText("setup.copyTheLogLocationForDetails")
		ui.exitCode = 1
	} else {
		ui.state.Completed = true
		ui.state.Progress.Percent = 100
		ui.exitCode = 0
	}
	state := ui.state
	eventContext := ui.ctx
	ui.mu.Unlock()
	wailsruntime.EventsEmit(eventContext, installerProgressEvent, state)
}

func (ui *InstallerUI) onProgress(progress Progress) {
	ui.mu.Lock()
	ui.state.Progress = progress
	if progress.LogPath != "" {
		ui.state.LogPath = progress.LogPath
	}
	state := ui.state
	ctx := ui.ctx
	ui.mu.Unlock()
	wailsruntime.EventsEmit(ctx, installerProgressEvent, state)
}

func (ui *InstallerUI) Cancel() {
	ui.mu.Lock()
	cancel := ui.cancel
	ui.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (ui *InstallerUI) CopyActivationCode() error {
	ui.mu.Lock()
	code := ui.state.Progress.UserCode
	ui.mu.Unlock()
	if code == "" {
		return errors.New(setupText("setup.thereIsNoActivationCodeToCopy"))
	}
	return copyUnicodeText(0, code)
}

func (ui *InstallerUI) CopyLogPath() error {
	ui.mu.Lock()
	path := ui.state.LogPath
	ui.mu.Unlock()
	if path == "" {
		return errors.New(setupText("setup.theLogLocationIsNotAvailableYet"))
	}
	return copyUnicodeText(0, path)
}

func (ui *InstallerUI) Close() {
	ui.mu.Lock()
	ctx := ui.ctx
	running := ui.state.Running
	ui.mu.Unlock()
	if !running {
		wailsruntime.Quit(ctx)
	}
}

func (ui *InstallerUI) exitStatus() int {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	return ui.exitCode
}

func (ui *InstallerUI) nativeFallbackOptions() (UIOptions, bool) {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	if ui.operationStarted {
		return UIOptions{}, false
	}
	fallback := ui.options
	fallback.WebAssets = nil
	return fallback, true
}

var setupTitleBarTheme = windowsoptions.ThemeSettings{
	LightModeTitleBar:          windowsoptions.RGB(246, 247, 250),
	LightModeTitleBarInactive:  windowsoptions.RGB(246, 247, 250),
	LightModeTitleText:         windowsoptions.RGB(29, 43, 68),
	LightModeTitleTextInactive: windowsoptions.RGB(138, 138, 138),
	LightModeBorder:            -1,
	LightModeBorderInactive:    -1,
	DarkModeTitleBar:           -1,
	DarkModeTitleBarInactive:   -1,
	DarkModeTitleText:          -1,
	DarkModeTitleTextInactive:  -1,
	DarkModeBorder:             -1,
	DarkModeBorderInactive:     -1,
}

// ADR-0127
func setWebWindowIcon() {
	process := win.GetCurrentProcessId()
	for _, window := range win.EnumWindows() {
		if _, owner, err := window.GetWindowThreadProcessId(); err != nil || owner != process {
			continue
		}
		if className, err := window.GetClassName(); err == nil && className == setupWindowClass {
			setWindowIconIfAvailable(window)
			return
		}
	}
}

// ADR-0127
func RunUI(installerOptions UIOptions) int {
	if installerOptions.Quiet {
		return runQuiet(installerOptions)
	}
	if installerOptions.WebAssets == nil {
		return RunNativeUI(installerOptions)
	}
	userDataPath, err := prepareWebView()
	if err != nil {
		fmt.Fprintln(os.Stderr, "PrinterMS modern UI unavailable; using native fallback:", RedactSecrets(err.Error()))
		return RunNativeUI(installerOptions)
	}
	defer removeWebViewProfile(userDataPath)
	controller := newInstallerUI(installerOptions)
	err = wails.Run(&options.App{
		Title:            windowTitle(installerOptions.Uninstall),
		Width:            840,
		Height:           580,
		MinWidth:         760,
		MinHeight:        540,
		DisableResize:    false,
		BackgroundColour: options.NewRGB(246, 247, 250),
		AssetServer:      setupAssetServer(installerOptions.Release, installerOptions.WebAssets),
		OnStartup:        controller.startup,
		OnDomReady: func(context.Context) {
			controller.domReady()
			setWebWindowIcon()
		},
		Bind: []interface{}{controller},
		Windows: &windowsoptions.Options{
			WindowClassName:                     setupWindowClass,
			DLLSearchPaths:                      windowsoptions.DLLSearchSystem32,
			WebviewUserDataPath:                 userDataPath,
			CustomTheme:                         &setupTitleBarTheme,
			Theme:                               windowsoptions.Light,
			BackdropType:                        windowsoptions.Mica,
			DisablePinchZoom:                    true,
			IsZoomControlEnabled:                false,
			WebviewDisableRendererCodeIntegrity: false,
			Messages: &windowsoptions.Messages{
				InstallationRequired: setupText("setup.microsoftEdgeWebView2IsRequiredForTheModernInstaller"),
				UpdateRequired:       setupText("setup.microsoftEdgeWebView2NeedsToBeUpdated"),
				MissingRequirements:  setupText("setup.missingWindowsComponent"),
				Webview2NotInstalled: setupText("setup.webview2IsNotInstalled"),
				Error:                setupText("setup.printermsInstallerError"),
				FailedToInstall:      setupText("setup.webview2CouldNotBeInstalledTheNativeFallbackInterface"),
				DownloadPage:         setupText("setup.theWebView2DownloadPageWillOpenMinimumRequiredVersion"),
				PressOKToInstall:     setupText("setup.pressOKToInstall"),
				ContactAdmin:         setupText("setup.contactYourAdministratorToInstallWebView2"),
				InvalidFixedWebview2: setupText("setup.theConfiguredWebView2RuntimeIsInvalid"),
				WebView2ProcessCrash: setupText("setup.theWebView2ProcessStoppedTheNativeFallbackInterfaceWill"),
			},
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "PrinterMS modern UI unavailable; using native fallback:", RedactSecrets(err.Error()))
		if fallback, safe := controller.nativeFallbackOptions(); safe {
			return RunNativeUI(fallback)
		}
		return 1
	}
	if controller.stalledWebView() {
		fmt.Fprintln(os.Stderr, "PrinterMS modern UI did not load; using native fallback")
		if fallback, safe := controller.nativeFallbackOptions(); safe {
			return RunNativeUI(fallback)
		}
	}
	return controller.exitStatus()
}
