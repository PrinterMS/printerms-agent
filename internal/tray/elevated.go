package tray

import (
	"path/filepath"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/publicstatus"
	"github.com/PrinterMS/printerms-agent/internal/updateapproval"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
)

const (
	elevatedFlag = "--elevated-action="

	ActionRestart       = "restart"
	ActionMaintenance   = "maintenance"
	approveUpdatePrefix = "approve-update:"
)

func ElevatedActionArgument(action string) string {
	return elevatedFlag + action
}

func ApproveUpdateAction(version string) string {
	return approveUpdatePrefix + version
}

// ADR-0121
func ParseElevatedAction(arguments []string) (string, bool) {
	if len(arguments) != 1 || !strings.HasPrefix(arguments[0], elevatedFlag) {
		return "", false
	}
	action := strings.TrimPrefix(arguments[0], elevatedFlag)
	switch action {
	case ActionRestart, ActionMaintenance:
		return action, true
	}
	if _, ok := approvedVersion(action); ok {
		return action, true
	}
	return "", false
}

func approvedVersion(action string) (string, bool) {
	version, found := strings.CutPrefix(action, approveUpdatePrefix)
	if !found {
		return "", false
	}
	return version, updateapproval.ValidVersion(version)
}

// ADR-0121
func ApprovableVersion(status *publicstatus.Status) string {
	if status == nil || !status.UpdateApproval || status.Update == nil {
		return ""
	}
	update := status.Update
	target := strings.TrimPrefix(update.TargetVersion, "v")
	if update.State != "blocked_by_policy" || update.Detail != "approval_required" ||
		target == "" || target == strings.TrimPrefix(status.AgentVersion, "v") {
		return ""
	}
	if !updateapproval.ValidVersion(target) {
		return ""
	}
	return target
}

func UpdateApprovalRequestFile(programData string) string {
	return filepath.Join(windowslayout.AgentDataDirectory(programData), updateapproval.FileName)
}

func maintenanceArguments(action string) []string {
	if action == ActionRestart {
		return []string{windowslayout.RestartServiceArgument}
	}
	return nil
}
