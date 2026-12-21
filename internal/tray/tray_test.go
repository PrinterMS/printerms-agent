package tray

import (
	"bytes"
	"image/png"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/publicstatus"
)

var testNow = time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) *time.Time {
	at := testNow.Add(-d)
	return &at
}

func healthyStatus(role string) *publicstatus.Status {
	return &publicstatus.Status{
		SchemaVersion: 1, UpdatedAt: testNow, AgentVersion: "1.11.0", Role: role, HeartbeatIntervalSeconds: 300,
		LastHeartbeatAt: ago(2 * time.Minute), LastAttemptAt: ago(2 * time.Minute), Printers: 12,
		Discovery: "complete", UpdateMode: "approval",
	}
}

func running(status *publicstatus.Status) Snapshot {
	return Snapshot{Service: ServiceRunning, Status: status, Now: testNow}
}

func TestEvaluateTrustsTheServiceStateThenTheHeartbeatAge(t *testing.T) {
	stale := healthyStatus(publicstatus.RoleActive)
	stale.LastHeartbeatAt, stale.LastAttemptAt, stale.LastAttemptFailed = ago(30*time.Minute), ago(time.Minute), true
	revoked := healthyStatus(publicstatus.RoleActive)
	revoked.Unauthorized = true
	fresh := healthyStatus(publicstatus.RoleActive)
	fresh.LastHeartbeatAt, fresh.LastAttemptAt = nil, nil
	restarted := healthyStatus(publicstatus.RoleActive)
	restarted.LastHeartbeatAt, restarted.LastAttemptAt = ago(40*time.Minute), nil
	slowInterval := healthyStatus(publicstatus.RoleActive)
	slowInterval.HeartbeatIntervalSeconds, slowInterval.LastHeartbeatAt = 3600, ago(90*time.Minute)

	cases := []struct {
		name     string
		snapshot Snapshot
		want     Condition
	}{
		{"active", running(healthyStatus(publicstatus.RoleActive)), ConditionActive},
		{"standby", running(healthyStatus(publicstatus.RoleStandby)), ConditionStandby},
		{"stopped wins over a fresh file", Snapshot{Service: ServiceStopped, Status: healthyStatus("active"), Now: testNow}, ConditionStopped},
		{"stopping", Snapshot{Service: ServiceStopping, Now: testNow}, ConditionStopped},
		{"starting", Snapshot{Service: ServiceStarting, Now: testNow}, ConditionStarting},
		{"not installed", Snapshot{Service: ServiceNotInstalled, Now: testNow}, ConditionNotInstalled},
		{"service manager unavailable", Snapshot{Service: ServiceUnknown, Now: testNow}, ConditionUnknown},
		{"running without a file", running(nil), ConditionNoStatus},
		{"revoked", running(revoked), ConditionUnauthorized},
		{"stale heartbeat after a failed attempt", running(stale), ConditionDisconnected},
		{"no heartbeat yet", running(fresh), ConditionConnecting},
		{"old heartbeat before the first attempt after a restart", running(restarted), ConditionConnecting},
		{"hourly heartbeat is not stale after 90 minutes", running(slowInterval), ConditionActive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Evaluate(tc.snapshot); got != tc.want {
				t.Fatalf("Evaluate() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStaleAfterNeverDropsBelowTenMinutes(t *testing.T) {
	if got := StaleAfter(publicstatus.Status{HeartbeatIntervalSeconds: 60}); got != 10*time.Minute {
		t.Fatalf("StaleAfter(1 min) = %v, want 10m", got)
	}
	if got := StaleAfter(publicstatus.Status{HeartbeatIntervalSeconds: 600}); got != 22*time.Minute {
		t.Fatalf("StaleAfter(10 min) = %v, want 22m", got)
	}
}

func TestLevelsMatchTheConditions(t *testing.T) {
	want := map[Condition]Level{
		ConditionActive: LevelOK, ConditionStandby: LevelStandby, ConditionDisconnected: LevelWarning,
		ConditionConnecting: LevelWarning, ConditionStarting: LevelWarning, ConditionStopped: LevelError,
		ConditionUnauthorized: LevelError, ConditionNotInstalled: LevelNeutral, ConditionNoStatus: LevelNeutral,
		ConditionUnknown: LevelNeutral,
	}
	for condition, level := range want {
		if got := LevelOf(condition); got != level {
			t.Errorf("LevelOf(%v) = %v, want %v", condition, got, level)
		}
	}
}

func TestViewInHungarian(t *testing.T) {
	status := healthyStatus(publicstatus.RoleStandby)
	status.Update = &publicstatus.Update{State: "blocked_by_policy", TargetVersion: "1.12.0", Detail: "approval_required"}
	view := NewPresenter(displaylanguage.Hungarian).View(running(status), "IRODA-PC")

	want := []string{
		"Számítógép: IRODA-PC", "Állapot: Tartalék", "Utolsó kapcsolat: 2 perce", "Nyomtatók: 12",
		"Verzió: 1.11.0, helyi korlátozás: frissítés csak jóváhagyás után", "Elérhető frissítés: 1.12.0, jóváhagyásra vár",
	}
	if strings.Join(view.Info, "|") != strings.Join(want, "|") {
		t.Fatalf("Info = %q,\nwant %q", view.Info, want)
	}
	if view.Tooltip != "PrinterMS Ügynök: Tartalék\nNyomtatók: 12" || view.Level != LevelStandby {
		t.Fatalf("Tooltip = %q, Level = %v", view.Tooltip, view.Level)
	}
}

func TestViewShowsAReleaseThatITInstalls(t *testing.T) {
	status := healthyStatus(publicstatus.RoleActive)
	status.UpdateMode = "managed"
	status.Update = &publicstatus.Update{State: "blocked_by_policy", TargetVersion: "1.12.0"}
	view := NewPresenter(displaylanguage.Hungarian).View(running(status), "IRODA-PC")
	if got := view.Info[len(view.Info)-1]; got != "Elérhető frissítés: 1.12.0, az IT telepíti" {
		t.Fatalf("update line = %q", got)
	}
}

func TestViewWithoutStatusShowsOnlyTheCondition(t *testing.T) {
	view := NewPresenter(displaylanguage.English).View(Snapshot{Service: ServiceStopped, Now: testNow}, "")
	if len(view.Info) != 1 || view.Info[0] != "Status: Stopped" || view.Tooltip != "PrinterMS Agent: Stopped" {
		t.Fatalf("view = %+v", view)
	}
}

func TestUpdateLineHidesTheRunningVersion(t *testing.T) {
	presenter := NewPresenter(displaylanguage.English)
	status := healthyStatus(publicstatus.RoleActive)
	status.Update = &publicstatus.Update{State: "succeeded", TargetVersion: "1.11.0"}
	if line := presenter.update(status); line != "" {
		t.Fatalf("update line = %q for the installed version", line)
	}
	for state, want := range map[string]string{
		"soak_waiting": "Update available: v1.12.0, installs after a 24 hour wait", "installing": "Updating to v1.12.0",
		"rolled_back": "Update failed: v1.12.0", "blocked_by_policy": "Update available: v1.12.0, IT installs it",
	} {
		status.Update = &publicstatus.Update{State: state, TargetVersion: "v1.12.0"}
		if got := presenter.update(status); got != want {
			t.Errorf("update(%s) = %q, want %q", state, got, want)
		}
	}
}

func TestRelativeTimesCountMinutesHoursAndDays(t *testing.T) {
	presenter := NewPresenter(displaylanguage.Hungarian)
	for elapsed, want := range map[time.Duration]string{
		10 * time.Second: "az imént", 5 * time.Minute: "5 perce", 3 * time.Hour: "3 órája", 72 * time.Hour: "3 napja",
	} {
		if got := presenter.relative(testNow.Add(-elapsed), testNow); got != want {
			t.Errorf("relative(%v) = %q, want %q", elapsed, got, want)
		}
	}
}

func TestReportHoldsTheSupportFacts(t *testing.T) {
	status := healthyStatus(publicstatus.RoleActive)
	status.LastAttemptFailed = true
	report := NewPresenter(displaylanguage.English).Report(running(status), "OFFICE-PC")
	for _, want := range []string{
		"PrinterMS Agent status\r\n", "Computer: OFFICE-PC\r\n", "Status: Active\r\n", "Service: running\r\n",
		"Role: active\r\n", "Printers: 12\r\n", "Version: 1.11.0\r\n", "Update mode: local restriction: updates only after approval\r\n",
		", failed\r\n", "Discovery: complete\r\n", "Update state: none\r\n", "Generated: ",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
}

func TestTooltipIsTruncatedToTheShellLimit(t *testing.T) {
	long := strings.Repeat("é", 200)
	if got := []rune(truncateRunes(long, maxTooltipRunes)); len(got) != maxTooltipRunes || got[len(got)-1] != '…' {
		t.Fatalf("truncated tooltip has %d runes", len(got))
	}
}

func TestLanguageFollowsTheWindowsDisplayLanguage(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "")
	if Language(true) != displaylanguage.Hungarian || Language(false) != displaylanguage.English {
		t.Fatal("display language mapping is wrong")
	}
	t.Setenv("PRINTERMS_LANGUAGE", "hu")
	if Language(false) != displaylanguage.Hungarian {
		t.Fatal("PRINTERMS_LANGUAGE does not override the display language")
	}
}

type notifierStep struct {
	at      time.Duration
	service ServiceState
	status  *publicstatus.Status
	title   string
}

func runNotifier(t *testing.T, steps []notifierStep) {
	t.Helper()
	notifier := NewNotifier(NewPresenter(displaylanguage.English))
	for index, step := range steps {
		notice, ok := notifier.Observe(Snapshot{Service: step.service, Status: step.status, Now: testNow.Add(step.at)})
		if !ok {
			notice.Title = ""
		}
		if notice.Title != step.title {
			t.Fatalf("step %d: notice %q, want %q", index, notice.Title, step.title)
		}
	}
}

func shifted(status *publicstatus.Status, at time.Duration) *publicstatus.Status {
	moved := *status
	heartbeat := testNow.Add(at - time.Minute)
	moved.LastHeartbeatAt, moved.LastAttemptAt = &heartbeat, &heartbeat
	return &moved
}

func TestNotifierIgnoresTheFirstObservationAndShortRestarts(t *testing.T) {
	active := healthyStatus(publicstatus.RoleActive)
	updated := *active
	updated.AgentVersion = "1.12.0"
	runNotifier(t, []notifierStep{
		{0, ServiceStopped, nil, ""},
		{time.Minute, ServiceRunning, shifted(active, time.Minute), "The PrinterMS Agent is connected again"},
		{2 * time.Minute, ServiceStopped, active, ""},
		{2*time.Minute + 20*time.Second, ServiceStarting, nil, ""},
		{2*time.Minute + 40*time.Second, ServiceRunning, shifted(&updated, 3*time.Minute), "The PrinterMS Agent was updated"},
		{4 * time.Minute, ServiceRunning, shifted(&updated, 4*time.Minute), ""},
	})
}

func TestNotifierAnnouncesALastingStopOnce(t *testing.T) {
	active := healthyStatus(publicstatus.RoleActive)
	runNotifier(t, []notifierStep{
		{0, ServiceRunning, active, ""},
		{time.Minute, ServiceStopped, active, ""},
		{2 * time.Minute, ServiceStopped, active, ""},
		{3 * time.Minute, ServiceStopped, active, "The PrinterMS Agent stopped"},
		{4 * time.Minute, ServiceStopped, active, ""},
	})
}

func TestNotifierAnnouncesFailoverAndConnectionChanges(t *testing.T) {
	standby := healthyStatus(publicstatus.RoleStandby)
	active := healthyStatus(publicstatus.RoleActive)
	disconnected := healthyStatus(publicstatus.RoleActive)
	disconnected.LastHeartbeatAt, disconnected.LastAttemptFailed = ago(time.Hour), true
	revoked := healthyStatus(publicstatus.RoleActive)
	revoked.Unauthorized = true
	runNotifier(t, []notifierStep{
		{0, ServiceRunning, standby, ""},
		{0, ServiceRunning, active, "This computer took over data collection"},
		{0, ServiceRunning, disconnected, "No connection to PrinterMS"},
		{0, ServiceRunning, active, "The PrinterMS Agent is connected again"},
		{0, ServiceRunning, revoked, "PrinterMS rejected this agent"},
	})
}

func TestStateIconsRenderEverySize(t *testing.T) {
	for _, level := range []Level{LevelNeutral, LevelOK, LevelStandby, LevelWarning, LevelError} {
		icons, err := StateIcons(level, level == LevelOK)
		if err != nil {
			t.Fatalf("StateIcons(%v) error = %v", level, err)
		}
		if len(icons) != 3 {
			t.Fatalf("StateIcons(%v) rendered %d sizes, want 3", level, len(icons))
		}
		for _, icon := range icons {
			decoded, err := png.Decode(bytes.NewReader(icon.PNG))
			if err != nil || decoded.Bounds().Dx() != icon.Size {
				t.Fatalf("icon %d px: %v", icon.Size, err)
			}
		}
	}
	icons, err := StateIcons(LevelError, false)
	if err != nil {
		t.Fatal(err)
	}
	large := BestIcon(icons, 48)
	decoded, err := png.Decode(bytes.NewReader(large.PNG))
	if err != nil {
		t.Fatal(err)
	}
	centre := large.Size - large.Size*9/32
	if r, g, b, a := decoded.At(centre, centre).RGBA(); r>>8 != 0xDC || g>>8 != 0x26 || b>>8 != 0x26 || a>>8 != 0xFF {
		t.Fatalf("badge centre = %x %x %x %x, want the red fill", r>>8, g>>8, b>>8, a>>8)
	}
}

func TestElevatedActionsAcceptOnlyKnownCommandLines(t *testing.T) {
	for _, action := range []string{ActionRestart, ActionMaintenance} {
		got, ok := ParseElevatedAction([]string{ElevatedActionArgument(action)})
		if !ok || got != action {
			t.Fatalf("ParseElevatedAction(%s) = %q, %v", action, got, ok)
		}
	}
	for _, arguments := range [][]string{nil, {"--elevated-action=format-c"}, {"--elevated-action=restart", "extra"}, {"restart"}} {
		if _, ok := ParseElevatedAction(arguments); ok {
			t.Fatalf("ParseElevatedAction(%q) accepted an unknown command line", arguments)
		}
	}
	if args := maintenanceArguments(ActionRestart); len(args) != 1 || args[0] != "--restart-service" {
		t.Fatalf("restart arguments = %q", args)
	}
	if args := maintenanceArguments(ActionMaintenance); len(args) != 0 {
		t.Fatalf("maintenance arguments = %q, want the plain maintenance window", args)
	}
}

func TestBestIconPicksTheSmallestSufficientSize(t *testing.T) {
	icons := []IconImage{{Size: 16}, {Size: 32}, {Size: 48}}
	for size, want := range map[int]int{16: 16, 20: 32, 24: 32, 32: 32, 40: 48, 64: 48} {
		if got := BestIcon(icons, size).Size; got != want {
			t.Errorf("BestIcon(%d) = %d, want %d", size, got, want)
		}
	}
}

func TestDarkTaskbarIconsHaveNoBlackStrokes(t *testing.T) {
	icons, err := StateIcons(LevelNeutral, true)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := png.Decode(bytes.NewReader(BestIcon(icons, 32).PNG))
	if err != nil {
		t.Fatal(err)
	}
	bounds := decoded.Bounds()
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			r, g, b, a := decoded.At(x, y).RGBA()
			if a>>8 > 0x80 && (299*(r>>8)+587*(g>>8)+114*(b>>8)) < 40*1000 {
				t.Fatalf("pixel %d,%d is near black on a dark taskbar", x, y)
			}
		}
	}
}

func TestApproveUpdateActionCarriesOnlyAValidRelease(t *testing.T) {
	action, ok := ParseElevatedAction([]string{ElevatedActionArgument(ApproveUpdateAction("1.12.0"))})
	if !ok || action != "approve-update:1.12.0" {
		t.Fatalf("ParseElevatedAction = %q, %v", action, ok)
	}
	if version, ok := approvedVersion(action); !ok || version != "1.12.0" {
		t.Fatalf("approvedVersion = %q, %v", version, ok)
	}
	for _, bad := range []string{"approve-update:", "approve-update:v1.12.0", "approve-update:1.12.0 --uninstall", "approve-update:../x"} {
		if _, ok := ParseElevatedAction([]string{ElevatedActionArgument(bad)}); ok {
			t.Errorf("ParseElevatedAction accepted %q", bad)
		}
	}
	if args := maintenanceArguments(action); len(args) != 0 {
		t.Fatalf("an approval started the maintenance program with %q", args)
	}
	if got := filepath.ToSlash(UpdateApprovalRequestFile("C:/ProgramData")); got != "C:/ProgramData/PrinterMS/Agent/update-approval-request.json" {
		t.Fatalf("request file = %s", got)
	}
}

func TestApprovableVersionNeedsALocalApprovalWaitAndACapableCollector(t *testing.T) {
	waiting := func(edit func(*publicstatus.Status)) *publicstatus.Status {
		status := healthyStatus(publicstatus.RoleActive)
		status.UpdateMode, status.UpdateApproval = "approval", true
		status.Update = &publicstatus.Update{State: "blocked_by_policy", Detail: "approval_required", TargetVersion: "v1.12.0"}
		if edit != nil {
			edit(status)
		}
		return status
	}
	if got := ApprovableVersion(waiting(nil)); got != "1.12.0" {
		t.Fatalf("approvable = %q", got)
	}
	for name, edit := range map[string]func(*publicstatus.Status){
		"older collector": func(s *publicstatus.Status) { s.UpdateApproval = false },
		"managed block":   func(s *publicstatus.Status) { s.Update.Detail = "" },
		"soak wait":       func(s *publicstatus.Status) { s.Update.State = "soak_waiting" },
		"running version": func(s *publicstatus.Status) { s.Update.TargetVersion = s.AgentVersion },
		"no update":       func(s *publicstatus.Status) { s.Update = nil },
		"bad version":     func(s *publicstatus.Status) { s.Update.TargetVersion = "1.12" },
	} {
		if got := ApprovableVersion(waiting(edit)); got != "" {
			t.Errorf("%s: approvable = %q", name, got)
		}
	}
	if ApprovableVersion(nil) != "" {
		t.Fatal("no status was approvable")
	}

	presenter := NewPresenter(displaylanguage.Hungarian)
	if view := presenter.View(running(waiting(nil)), "IRODA-PC"); view.ApproveVersion != "1.12.0" {
		t.Fatalf("view approve version = %q", view.ApproveVersion)
	}
	if view := presenter.View(Snapshot{Service: ServiceStopped, Status: waiting(nil), Now: testNow}, ""); view.ApproveVersion != "" {
		t.Fatal("a stopped collector offered an approval")
	}
	if got := presenter.ApproveLabel("1.12.0"); got != "Frissítés telepítése most: 1.12.0…" {
		t.Fatalf("label = %q", got)
	}
	if title, body := presenter.ApproveConfirmation("1.12.0"); title == "" || !strings.Contains(body, "1.12.0") || !strings.Contains(body, "rendszergazdai") {
		t.Fatalf("confirmation = %q / %q", title, body)
	}
}
