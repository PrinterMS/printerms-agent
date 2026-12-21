package windowsinstaller

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
)

const (
	CollectorServiceName = "printerms-agent"
	RemovalServiceName   = "printerms-agent-decommission-helper"
	UpdateServiceName    = "printerms-agent-update-helper"

	SetupExecutableName = "PrinterMS-Agent-Setup.exe"
	AgentExecutableName = "printerms-agent.exe"
	AgentConfigName     = "agent.json"

	ReleaseChannelProduction  = "production"
	ReleaseChannelStaging     = "staging"
	ReleaseChannelDevelopment = "development"
)

var (
	versionPattern     = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$`)
	identityEKUPattern = regexp.MustCompile(`^1\.3\.6\.1\.4\.1\.311\.97\.(?:\d+\.)*\d+$`)
	sha256Pattern      = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
)

// ADR-0124
type ReleaseInfo struct {
	Version           string
	Channel           string
	ServerURL         string
	AgentSHA256       string
	SignerIdentityEKU string
	Development       bool
}

func (r ReleaseInfo) Validate() error {
	if !versionPattern.MatchString(strings.TrimSpace(r.Version)) {
		return errors.New(setupText("setup.theInstallerVersionIsMissingOrInvalid"))
	}
	if !sha256Pattern.MatchString(strings.TrimSpace(r.AgentSHA256)) {
		return errors.New(setupText("setup.theEmbeddedAgentSHA256IdentifierIsMissingOr"))
	}
	if !identityEKUPattern.MatchString(strings.TrimSpace(r.SignerIdentityEKU)) {
		return errors.New(setupText("setup.thePrinterMSSignerIdentityIsNotSecurelyPinned"))
	}

	provenance := newIdentityProvenance(r.Channel, r.ServerURL)
	if err := provenance.validate(); err != nil {
		return err
	}
	if provenance.Channel == ReleaseChannelDevelopment && !r.Development {
		return errors.New(setupText("setup.aDevelopmentAPIAddressCanOnlyBeUsedIn"))
	}
	return nil
}

type Stage string

const (
	StagePreflight  Stage = "preflight"
	StageVerify     Stage = "verify"
	StageActivation Stage = "activation"
	StageCommit     Stage = "commit"
	StageService    Stage = "service"
	StageHealth     Stage = "health"
	StageComplete   Stage = "complete"
	StageRollback   Stage = "rollback"
	StageUninstall  Stage = "uninstall"
)

// ADR-0124
type Progress struct {
	Stage     Stage
	Percent   int
	Title     string
	Detail    string
	UserCode  string
	ExpiresAt time.Time
	LogPath   string
}

type ProgressFunc func(Progress)

func activationWaitingDetail() string {
	return setupText("setup.enterThisCodeInPrinterMSNetworksNewAgentOr")
}

func describeActivationTarget(approval deviceauth.Approval) string {
	parts := make([]string, 0, 2)
	for _, value := range []string{approval.OrganizationName, approval.NetworkName} {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	description := strings.Join(parts, " / ")
	if node := strings.TrimSpace(approval.NodeName); node != "" && description != "" {
		description += " (" + node + ")"
	}
	return description
}

// ADR-0124
type SetupError struct {
	Code    string
	Message string
	Cause   error
}

func (e *SetupError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code == "" {
		return e.Message
	}
	return fmt.Sprintf("%s (%s)", e.Message, e.Code)
}

func (e *SetupError) Unwrap() error { return e.Cause }

func setupError(code, message string, cause error) error {
	return &SetupError{Code: code, Message: message, Cause: cause}
}
