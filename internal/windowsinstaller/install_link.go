package windowsinstaller

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/installtoken"
)

const (
	installLinkLookupTimeout  = 5 * time.Second
	installLinkFailureTimeout = 5 * time.Second
)

var setupErrorCodePattern = regexp.MustCompile(`^PMS-[A-Z][0-9]{3}$`)

// ADR-0541
func ResolveInstallToken(flagValue, executablePath string) (string, error) {
	if strings.TrimSpace(flagValue) != "" {
		token, err := installtoken.Parse(flagValue)
		if err != nil {
			return "", fmt.Errorf("--install-token: %w", err)
		}
		return token, nil
	}
	return installtoken.FromInstallerFileName(executablePath), nil
}

type InstallLinkSummary struct {
	ServiceName  string `json:"serviceName"`
	ContactName  string `json:"contactName,omitempty"`
	ContactPhone string `json:"contactPhone,omitempty"`
	ClientName   string `json:"clientName"`
	NetworkName  string `json:"networkName"`
	Joinable     bool   `json:"joinable"`
}

type installLinkAPI interface {
	InstallLinkStatus(context.Context, string) (client.InstallLinkStatus, error)
	ReportInstallSetupFailure(context.Context, string, string) error
	NodeStatusAvailable(context.Context, string) (bool, error)
}

// ADR-0541
func statusShortcutPlan(upgrade, present bool) (remove, lookup bool) {
	if !upgrade {
		return true, true
	}
	return false, !present
}

// ADR-0541
func nodeStatusAvailable(ctx context.Context, api installLinkAPI, serverURL string, deviceToken []byte) bool {
	if api == nil || len(deviceToken) == 0 || installtoken.AgentSiteFor(serverURL) == "" {
		return false
	}
	lookup, cancel := context.WithTimeout(ctx, installLinkLookupTimeout)
	defer cancel()
	available, err := api.NodeStatusAvailable(lookup, installtoken.NodeStatusKey(string(deviceToken)))
	return err == nil && available
}

func fetchInstallLinkSummary(ctx context.Context, api installLinkAPI, token string) (InstallLinkSummary, bool) {
	if token == "" || api == nil {
		return InstallLinkSummary{}, false
	}
	lookup, cancel := context.WithTimeout(ctx, installLinkLookupTimeout)
	defer cancel()
	status, err := api.InstallLinkStatus(lookup, token)
	if err != nil || strings.TrimSpace(status.ServiceName) == "" {
		return InstallLinkSummary{}, false
	}
	return InstallLinkSummary{
		ServiceName: displayValue(status.ServiceName), ContactName: displayValue(status.ContactName),
		ContactPhone: displayValue(status.ContactPhone), ClientName: displayValue(status.ClientName),
		NetworkName: displayValue(status.NetworkName), Joinable: status.Joinable,
	}, true
}

func displayValue(value string) string {
	value = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value)), " ")
	if runes := []rune(value); len(runes) > 120 {
		value = string(runes[:120])
	}
	return value
}

func installLinkCompletionDetail(connected string) string {
	return fmt.Sprintf(setupText("setup.connectedDiscoveryInProgressWindowCanBeClosed"), connected)
}

// ADR-0541
func reportInstallSetupFailure(ctx context.Context, api installLinkAPI, token string, failure error) {
	if token == "" || api == nil || failure == nil {
		return
	}
	var setupErr *SetupError
	if !errors.As(failure, &setupErr) || !setupErrorCodePattern.MatchString(setupErr.Code) {
		return
	}
	report, cancel := context.WithTimeout(context.WithoutCancel(ctx), installLinkFailureTimeout)
	defer cancel()
	_ = api.ReportInstallSetupFailure(report, token, setupErr.Code)
}
