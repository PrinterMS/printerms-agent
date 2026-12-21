package tray

import (
	"embed"
	"os"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

type messages struct {
	AgentName string

	ConditionUnknown, ConditionNotInstalled, ConditionStopped, ConditionStarting, ConditionNoStatus,
	ConditionUnauthorized, ConditionConnecting, ConditionDisconnected, ConditionStandby, ConditionActive string

	ComputerLine, StatusLine, LastContactLine, LastContactNever, PrintersLine, VersionLine    string
	UpdateModeApproval, UpdateModeAutomatic, UpdateModeManaged                                string
	UpdateWaitingApproval, UpdateWaitingIT, UpdateWaitingSoak, UpdateInProgress, UpdateFailed string
	JustNow, MinutesAgo, HoursAgo, DaysAgo                                                    string

	MenuCheckNow, MenuOpenStatusPage, MenuCopyStatus, MenuRestartService, MenuMaintenance, MenuExit string
	MenuApproveUpdate, ApproveConfirmTitle, ApproveConfirmBody                                      string
	NoticeApprovalSentBody, NoticeApprovalStaleBody, NoticeApprovalFailedBody                       string

	NoticeStoppedTitle, NoticeStoppedBody                 string
	NoticeDisconnectedTitle, NoticeDisconnectedBody       string
	NoticeUnauthorizedTitle, NoticeUnauthorizedBody       string
	NoticePromotedTitle, NoticePromotedBody               string
	NoticeRestoredTitle, NoticeRestoredBody               string
	NoticeUpdatedTitle, NoticeUpdatedBody                 string
	NoticeCopiedBody, NoticeCheckSentBody                 string
	NoticeActionFailedTitle, NoticeMaintenanceMissingBody string

	ReportTitle, ReportComputer, ReportCondition, ReportRole, ReportService, ReportLastContact string
	ReportLastAttempt, ReportAttemptFailed, ReportAttemptSucceeded, ReportPrinters             string
	ReportDiscovery, ReportVersion, ReportUpdateMode, ReportUpdateState, ReportGenerated       string
	RoleActive, RoleStandby                                                                    string
	ServiceRunning, ServiceStopped, ServiceStarting, ServiceStopping, ServiceNotInstalled      string
	ServiceUnknown, ValueNone                                                                  string
}

//go:embed tray-messages.*.json
var catalogFiles embed.FS

var catalog = displaylanguage.MustLoadCatalog[messages](catalogFiles, "tray-messages")

func Language(hungarianUI bool) displaylanguage.Language {
	if value := os.Getenv("PRINTERMS_LANGUAGE"); value != "" {
		if language, err := displaylanguage.Parse(value); err == nil {
			return language
		}
	}
	if hungarianUI {
		return displaylanguage.Hungarian
	}
	return displaylanguage.English
}

func textFor(language displaylanguage.Language) messages {
	if text, ok := catalog[language]; ok {
		return text
	}
	return catalog[displaylanguage.Hungarian]
}
