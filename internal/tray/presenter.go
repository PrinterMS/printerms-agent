package tray

import (
	"fmt"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/publicstatus"
)

// ADR-0120
const maxTooltipRunes = 127

type Presenter struct {
	text messages
}

func NewPresenter(language displaylanguage.Language) Presenter {
	return Presenter{text: textFor(language)}
}

type View struct {
	Condition      Condition
	Level          Level
	Tooltip        string
	Info           []string
	ApproveVersion string
}

type Labels struct {
	CheckNow, OpenStatusPage, CopyStatus, RestartService, Maintenance, Exit string
}

func (p Presenter) Labels() Labels {
	return Labels{
		CheckNow: p.text.MenuCheckNow, OpenStatusPage: p.text.MenuOpenStatusPage, CopyStatus: p.text.MenuCopyStatus,
		RestartService: p.text.MenuRestartService, Maintenance: p.text.MenuMaintenance, Exit: p.text.MenuExit,
	}
}

func (p Presenter) View(snapshot Snapshot, computer string) View {
	condition := Evaluate(snapshot)
	label := p.condition(condition)
	view := View{Condition: condition, Level: LevelOf(condition), Tooltip: p.text.AgentName + ": " + label}
	if computer != "" {
		view.Info = append(view.Info, fmt.Sprintf(p.text.ComputerLine, computer))
	}
	view.Info = append(view.Info, fmt.Sprintf(p.text.StatusLine, label))
	status := snapshot.Status
	if status == nil || condition == ConditionNotInstalled {
		view.Tooltip = truncateRunes(view.Tooltip, maxTooltipRunes)
		return view
	}
	view.Info = append(view.Info,
		fmt.Sprintf(p.text.LastContactLine, p.lastContact(status, snapshot.Now)),
		fmt.Sprintf(p.text.PrintersLine, status.Printers),
		fmt.Sprintf(p.text.VersionLine, p.version(status)),
	)
	if update := p.update(status); update != "" {
		view.Info = append(view.Info, update)
	}
	if condition.Running() {
		view.ApproveVersion = ApprovableVersion(status)
	}
	if condition.healthy() {
		view.Tooltip += "\n" + fmt.Sprintf(p.text.PrintersLine, status.Printers)
	}
	view.Tooltip = truncateRunes(view.Tooltip, maxTooltipRunes)
	return view
}

// ADR-0121
func (p Presenter) Report(snapshot Snapshot, computer string) string {
	condition := Evaluate(snapshot)
	lines := [][2]string{
		{p.text.ReportComputer, valueOr(computer, p.text.ValueNone)},
		{p.text.ReportCondition, p.condition(condition)},
		{p.text.ReportService, p.service(snapshot.Service)},
	}
	if status := snapshot.Status; status != nil {
		attempt := p.text.ValueNone
		if status.LastAttemptAt != nil {
			outcome := p.text.ReportAttemptSucceeded
			if status.LastAttemptFailed {
				outcome = p.text.ReportAttemptFailed
			}
			attempt = p.timestamp(*status.LastAttemptAt, snapshot.Now) + ", " + outcome
		}
		contact := p.text.ValueNone
		if status.LastHeartbeatAt != nil {
			contact = p.timestamp(*status.LastHeartbeatAt, snapshot.Now)
		}
		updateState := p.text.ValueNone
		if status.Update != nil {
			updateState = strings.TrimSpace(status.Update.State + " " + status.Update.Detail + " " + status.Update.TargetVersion)
		}
		lines = append(lines,
			[2]string{p.text.ReportRole, p.role(status.Role)},
			[2]string{p.text.ReportLastContact, contact},
			[2]string{p.text.ReportLastAttempt, attempt},
			[2]string{p.text.ReportPrinters, fmt.Sprint(status.Printers)},
			[2]string{p.text.ReportDiscovery, valueOr(status.Discovery, p.text.ValueNone)},
			[2]string{p.text.ReportVersion, status.AgentVersion},
			[2]string{p.text.ReportUpdateMode, valueOr(p.updateMode(status.UpdateMode), p.text.ValueNone)},
			[2]string{p.text.ReportUpdateState, updateState},
		)
	}
	lines = append(lines, [2]string{p.text.ReportGenerated, snapshot.Now.Local().Format("2006-01-02 15:04:05 -07:00")})
	var report strings.Builder
	report.WriteString(p.text.ReportTitle + "\r\n")
	for _, line := range lines {
		report.WriteString(line[0] + ": " + line[1] + "\r\n")
	}
	return report.String()
}

func (p Presenter) condition(condition Condition) string {
	return map[Condition]string{
		ConditionUnknown: p.text.ConditionUnknown, ConditionNotInstalled: p.text.ConditionNotInstalled,
		ConditionStopped: p.text.ConditionStopped, ConditionStarting: p.text.ConditionStarting,
		ConditionNoStatus: p.text.ConditionNoStatus, ConditionUnauthorized: p.text.ConditionUnauthorized,
		ConditionConnecting: p.text.ConditionConnecting, ConditionDisconnected: p.text.ConditionDisconnected,
		ConditionStandby: p.text.ConditionStandby, ConditionActive: p.text.ConditionActive,
	}[condition]
}

func (p Presenter) service(state ServiceState) string {
	return map[ServiceState]string{
		ServiceUnknown: p.text.ServiceUnknown, ServiceNotInstalled: p.text.ServiceNotInstalled,
		ServiceStopped: p.text.ServiceStopped, ServiceStarting: p.text.ServiceStarting,
		ServiceRunning: p.text.ServiceRunning, ServiceStopping: p.text.ServiceStopping,
	}[state]
}

func (p Presenter) role(role string) string {
	if role == publicstatus.RoleStandby {
		return p.text.RoleStandby
	}
	return p.text.RoleActive
}

func (p Presenter) updateMode(mode string) string {
	switch mode {
	case "approval":
		return p.text.UpdateModeApproval
	case "automatic":
		return p.text.UpdateModeAutomatic
	case "managed":
		return p.text.UpdateModeManaged
	}
	return ""
}

func (p Presenter) version(status *publicstatus.Status) string {
	if mode := p.updateMode(status.UpdateMode); mode != "" {
		return status.AgentVersion + ", " + mode
	}
	return status.AgentVersion
}

func (p Presenter) update(status *publicstatus.Status) string {
	update := status.Update
	if update == nil || update.TargetVersion == "" ||
		strings.TrimPrefix(update.TargetVersion, "v") == strings.TrimPrefix(status.AgentVersion, "v") {
		return ""
	}
	switch update.State {
	case "blocked_by_policy":
		if update.Detail == "approval_required" {
			return fmt.Sprintf(p.text.UpdateWaitingApproval, update.TargetVersion)
		}
		return fmt.Sprintf(p.text.UpdateWaitingIT, update.TargetVersion)
	case "soak_waiting":
		return fmt.Sprintf(p.text.UpdateWaitingSoak, update.TargetVersion)
	case "manifest_verified", "update_required", "candidate_staged", "installing", "probation":
		return fmt.Sprintf(p.text.UpdateInProgress, update.TargetVersion)
	case "failed", "rolled_back":
		return fmt.Sprintf(p.text.UpdateFailed, update.TargetVersion)
	}
	return ""
}

func (p Presenter) lastContact(status *publicstatus.Status, now time.Time) string {
	if status.LastHeartbeatAt == nil {
		return p.text.LastContactNever
	}
	return p.relative(*status.LastHeartbeatAt, now)
}

func (p Presenter) relative(at, now time.Time) string {
	elapsed := now.Sub(at)
	switch {
	case elapsed < time.Minute:
		return p.text.JustNow
	case elapsed < time.Hour:
		return fmt.Sprintf(p.text.MinutesAgo, int(elapsed/time.Minute))
	case elapsed < 48*time.Hour:
		return fmt.Sprintf(p.text.HoursAgo, int(elapsed/time.Hour))
	default:
		return fmt.Sprintf(p.text.DaysAgo, int(elapsed/(24*time.Hour)))
	}
}

func (p Presenter) timestamp(at, now time.Time) string {
	return at.Local().Format("2006-01-02 15:04:05") + " (" + p.relative(at, now) + ")"
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func truncateRunes(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit-1]) + "…"
}

func (p Presenter) ApproveLabel(version string) string {
	return fmt.Sprintf(p.text.MenuApproveUpdate, version)
}

func (p Presenter) ApproveConfirmation(version string) (title, body string) {
	return p.text.ApproveConfirmTitle, fmt.Sprintf(p.text.ApproveConfirmBody, version)
}
