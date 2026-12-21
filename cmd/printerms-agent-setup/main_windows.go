//go:build windows

package main

import (
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"runtime"

	_ "github.com/PrinterMS/printerms-agent/internal/dllsearch"
	"github.com/PrinterMS/printerms-agent/internal/windowsinstaller"
)

// ADR-0062

//go:embed _frontend/dist
var embeddedWebUI embed.FS

// ADR-0062
var (
	version                  = "0.0.0-dev"
	releaseChannel           = "development"
	agentSHA256              = "0000000000000000000000000000000000000000000000000000000000000000"
	serverURL                = "http://127.0.0.1:8080"
	windowsSignerIdentityEKU = "1.3.6.1.4.1.311.97.1"
	developmentBuild         = "false"
)

func main() {
	arguments, err := windowsinstaller.ParseSetupArgs(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		windowsinstaller.ReportSetupArgumentError(err.Error(), quietRequested(os.Args[1:]))
		os.Exit(2)
	}

	if arguments.ShowVersion {
		fmt.Fprintln(os.Stdout, version)
		return
	}
	release := windowsinstaller.ReleaseInfo{
		Version:           version,
		Channel:           releaseChannel,
		ServerURL:         serverURL,
		AgentSHA256:       agentSHA256,
		SignerIdentityEKU: windowsSignerIdentityEKU,
		Development:       developmentBuild == "true",
	}
	if arguments.RestartService {
		if err := windowsinstaller.RestartCollector(release); err != nil {
			windowsinstaller.ReportRestartFailure(err.Error(), arguments.Quiet)
			os.Exit(1)
		}
		return
	}
	if arguments.Uninstall {
		relaunched, relaunchErr := windowsinstaller.RelaunchProtectedUninstaller(release, arguments.Quiet)
		if relaunchErr != nil {
			fmt.Fprintln(os.Stderr, "PrinterMS protected uninstaller:", relaunchErr)
			os.Exit(1)
		}
		if relaunched {
			return
		}
	}
	executable, _ := os.Executable()
	installToken, tokenErr := windowsinstaller.ResolveInstallToken(arguments.InstallTokenFlag, executable)
	if tokenErr != nil {
		windowsinstaller.ReportSetupArgumentError(tokenErr.Error(), arguments.Quiet)
		os.Exit(2)
	}
	if arguments.Uninstall {
		installToken = ""
	}
	payload, payloadErr := embeddedAgentPayload()
	runtime.LockOSThread()
	webAssets, webAssetsErr := fs.Sub(embeddedWebUI, "_frontend/dist")
	if webAssetsErr != nil {
		fmt.Fprintln(os.Stderr, "PrinterMS web UI:", webAssetsErr)
	}
	exitCode := windowsinstaller.RunUI(windowsinstaller.UIOptions{
		Release:        release,
		Payload:        payload,
		PayloadError:   payloadErr,
		Uninstall:      arguments.Uninstall,
		Quiet:          arguments.Quiet,
		WebAssets:      webAssets,
		RequestedCIDRs: arguments.RequestedCIDRs,
		InstallToken:   installToken,
		UpdateMode:     arguments.UpdateMode,
		TrayPayload:    embeddedTrayPayload(),
		TrayChoice:     arguments.TrayChoice,
	})
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

// ADR-0062
func quietRequested(arguments []string) bool {
	for _, argument := range arguments {
		switch argument {
		case "-quiet", "--quiet", "-quiet=true", "--quiet=true":
			return true
		}
	}
	return false
}
