package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/installtoken"
)

const activationResumePollInterval = 15 * time.Second

func (a *Agent) activatePublicly(ctx context.Context) error {
	store := deviceauth.FileStore{Path: a.cfg.ActivationAuthorizationPath()}
	statusPath := a.cfg.ActivationStatusPath()
	codeCommand := deviceauth.ActivationCodeCommand(a.cfg.RuntimeMode)
	deviceauth.TakeResumeRequest(a.cfg.ActivationResumePath())
	installToken := a.activationInstallToken()
	for {
		token := installToken
		installToken = ""
		err := deviceauth.ActivatePublic(ctx, a.cfg, a.client, a.log, deviceauth.PublicOptions{
			Hostname:     a.host,
			InstallToken: token,
			InstallTokenRefused: func(string) {
				a.forgetInstallToken()
			},
			Wait:           a.activationWait,
			LocalSubnets:   discovery.LocalIPv4Subnets(),
			RequestedCIDRs: a.cfg.CIDRs,
			Store:          store,
			Notify: func(notice deviceauth.Notice) {
				a.printBanner(func(w io.Writer) error {
					return deviceauth.WriteCodeBanner(w, notice.UserCode, notice.ExpiresAt, codeCommand)
				})
				a.writeActivationStatus(statusPath, deviceauth.Status{
					State: deviceauth.StatusWaiting, UserCode: notice.UserCode, ExpiresAt: notice.ExpiresAt,
				})
			},
			Approved: func(approval deviceauth.Approval) {
				a.forgetInstallToken()
				a.writeActivationStatus(statusPath, deviceauth.Status{
					State: deviceauth.StatusApproved, OrganizationName: approval.OrganizationName,
					NetworkName: approval.NetworkName, NodeName: approval.NodeName,
				})
				a.printBanner(func(w io.Writer) error { return deviceauth.WriteApprovedBanner(w, approval) })
				a.log.Info("agent connected to PrinterMS",
					slog.String("organization", approval.OrganizationName), slog.String("network", approval.NetworkName),
					slog.String("node", approval.NodeName))
			},
		})
		switch {
		case err == nil:
			return nil
		case errors.Is(err, deviceauth.ErrActivationDenied):
			a.writeActivationStatus(statusPath, deviceauth.Status{State: deviceauth.StatusDenied})
			a.printBanner(func(w io.Writer) error { return deviceauth.WriteDeniedBanner(w, codeCommand) })
		case errors.Is(err, deviceauth.ErrActivationDormant):
			a.writeActivationStatus(statusPath, deviceauth.Status{State: deviceauth.StatusDormant})
			a.printBanner(func(w io.Writer) error { return deviceauth.WriteDormantBanner(w, codeCommand) })
			a.log.Warn("no approval within the waiting limit; activation paused until restart or `--activation-code`")
		default:
			return err
		}
		if !a.waitForActivationResume(ctx) {
			return ctx.Err()
		}
		a.log.Info("activation resumed on request; requesting a new code")
	}
}

func (a *Agent) activationInstallToken() string {
	if token := strings.TrimSpace(a.cfg.InstallToken); token != "" {
		a.log.Info("using install link token from DCA_INSTALL_TOKEN", slog.String("installToken", installtoken.Hint(installtoken.Normalize(token))))
		return token
	}
	token, err := installtoken.Read(a.cfg.DataDir)
	if err != nil {
		a.log.Warn("ignoring unreadable install token file; using the activation code", slog.String("error", err.Error()))
		a.forgetInstallToken()
		return ""
	}
	if token != "" {
		a.log.Info("using install link token from the installer", slog.String("installToken", installtoken.Hint(token)))
	}
	return token
}

func (a *Agent) forgetInstallToken() {
	if err := installtoken.Remove(a.cfg.DataDir); err != nil {
		a.log.Warn("could not remove the install token file", slog.String("error", err.Error()))
	}
}

func (a *Agent) waitForActivationResume(ctx context.Context) bool {
	resumePath := a.cfg.ActivationResumePath()
	wait := a.activationWait
	if wait == nil {
		wait = sleepCtx
	}
	for {
		if deviceauth.TakeResumeRequest(resumePath) {
			return true
		}
		if !wait(ctx, activationResumePollInterval) {
			return false
		}
	}
}

func (a *Agent) printBanner(write func(io.Writer) error) {
	output := a.activationOutput
	if output == nil {
		output = os.Stdout
	}
	if err := write(output); err != nil {
		a.log.Warn("could not print activation message", slog.String("error", err.Error()))
	}
}

func (a *Agent) writeActivationStatus(path string, status deviceauth.Status) {
	if err := deviceauth.WriteStatus(path, status); err != nil {
		a.log.Warn("could not write activation status", slog.String("error", err.Error()))
	}
}
