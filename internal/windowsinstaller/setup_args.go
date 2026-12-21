package windowsinstaller

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

type SetupArgs struct {
	Uninstall        bool
	Quiet            bool
	ShowVersion      bool
	RestartService   bool
	TrayChoice       string
	RequestedCIDRs   []string
	InstallTokenFlag string
	UpdateMode       string
}

// ADR-0124
type InstallOptions struct {
	RequestedCIDRs    []string
	InstallToken      string
	UpdateMode        string
	TrayPayload       []byte
	TrayChoice        string
	StartTray         bool
	ActivationContext context.Context
}

func ParseSetupArgs(arguments []string, output io.Writer) (SetupArgs, error) {
	if _, err := displaylanguage.Parse(os.Getenv("PRINTERMS_LANGUAGE")); err != nil {
		return SetupArgs{}, err
	}
	var parsed SetupArgs
	flags := flag.NewFlagSet("PrinterMS-Agent-Setup", flag.ContinueOnError)
	flags.SetOutput(output)
	flags.BoolVar(&parsed.Uninstall, "uninstall", false, "remove PrinterMS Agent from this computer")
	flags.BoolVar(&parsed.Quiet, "quiet", false, "run without interactive confirmation (enterprise deployment)")
	flags.BoolVar(&parsed.ShowVersion, "version", false, "print setup version")
	flags.BoolVar(&parsed.RestartService, "restart-service", false, "restart the PrinterMS Agent service and exit")
	noTray := flags.Bool("no-tray", false, "do not install the notification-area icon; kept by later upgrades until --tray")
	tray := flags.Bool("tray", false, "install the notification-area icon again after an earlier --no-tray")
	flags.StringVar(&parsed.InstallTokenFlag, "install-token", "", "install link token; normally read from the Setup file name")
	ranges := flags.String("ranges", "", "comma-separated IPv4 addresses and /16../32 ranges the agent should watch, e.g. 10.20.0.0/24,10.20.1.15")
	updateMode := flags.String("update-mode", "", "automatic (default: follow the update policy set in PrinterMS), approval (install an update only after it is requested in PrinterMS) or managed (never self-update; IT installs updates); an upgrade keeps the existing mode unless this is given")
	_ = flags.String("invitation-file", "", "deprecated and ignored: activation now uses a code approved in PrinterMS")
	if err := flags.Parse(arguments); err != nil {
		return SetupArgs{}, err
	}
	requested, err := ParseRequestedRanges(*ranges)
	if err != nil {
		return SetupArgs{}, err
	}
	parsed.RequestedCIDRs = requested
	mode, err := ParseSetupUpdateMode(*updateMode)
	if err != nil {
		return SetupArgs{}, err
	}
	parsed.UpdateMode = mode
	switch {
	case *noTray && *tray:
		return SetupArgs{}, errors.New(setupText("setup.trayOptionsConflict"))
	case *noTray:
		parsed.TrayChoice = TrayChoiceDisabled
	case *tray:
		parsed.TrayChoice = TrayChoiceEnabled
	}
	return parsed, nil
}

const (
	TrayChoiceEnabled  = "enabled"
	TrayChoiceDisabled = "disabled"
)

func installTrayChoice(existing, choice string) string {
	switch choice {
	case TrayChoiceDisabled:
		return config.WindowsTrayDisabled
	case TrayChoiceEnabled:
		return ""
	}
	return existing
}

func ParseRequestedRanges(value string) ([]string, error) {
	requested, err := config.ParseScanRanges(value)
	if err == nil {
		return requested, nil
	}
	return nil, localizeRequestedRangeError(err, rangeCatalog[displaylanguage.Current()])
}
