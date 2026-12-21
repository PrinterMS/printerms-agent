package deviceauth

import (
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

const bannerRule = "============================================================"

func ActivationCodeCommand(runtimeMode string) string {
	return activationCodeCommand(runtime.GOOS, runtimeMode)
}

func activationCodeCommand(goos, runtimeMode string) string {
	messages := currentActivationMessages()
	command := messages.NativeCommand
	switch {
	case runtimeMode == "container":
		command = messages.ContainerCommand
	case goos == "windows":
		command = messages.WindowsCommand
	}
	return strings.ReplaceAll(command, "{language}", string(displaylanguage.Current()))
}

func WriteCodeBanner(writer io.Writer, userCode string, expiresAt time.Time, command string) error {
	return writeCodeBanner(writer, userCode, expiresAt, currentActivationMessages().CodeAgain+"\n      "+command)
}

func WriteSetupCodeBanner(writer io.Writer, userCode string, expiresAt time.Time) error {
	return writeCodeBanner(writer, userCode, expiresAt, currentActivationMessages().SetupFooter)
}

func writeCodeBanner(writer io.Writer, userCode string, expiresAt time.Time, footer string) error {
	_, err := fmt.Fprintf(writer, currentActivationMessages().CodeBanner, bannerRule, userCode, expiresAt.Local().Format("2006-01-02 15:04"), footer, bannerRule)
	return err
}

func WriteApprovedBanner(writer io.Writer, approval Approval) error {
	_, err := fmt.Fprintf(writer, currentActivationMessages().ApprovedBanner, bannerRule, orDash(approval.OrganizationName), orDash(approval.NetworkName), orDash(approval.NodeName), bannerRule)
	return err
}

func WriteDeniedBanner(writer io.Writer, command string) error {
	_, err := fmt.Fprintf(writer, currentActivationMessages().DeniedBanner, bannerRule, command, bannerRule)
	return err
}

func WriteDormantBanner(writer io.Writer, command string) error {
	_, err := fmt.Fprintf(writer, currentActivationMessages().DormantBanner, bannerRule, command, bannerRule)
	return err
}

func orDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}
