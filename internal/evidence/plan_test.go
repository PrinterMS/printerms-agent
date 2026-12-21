package evidence

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
)

var planNow = time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC)

func planJSON(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	plan := map[string]any{
		"plan": 1, "id": "sha256:" + strings.Repeat("ab", 32), "expires_at": "2027-03-01T00:00:00Z",
		"default":  map[string]any{"cadence_hours": 24, "survey": "allow", "channels": []string{"snmp", "ipp", "web"}},
		"families": []any{}, "devices": []any{},
	}
	if mutate != nil {
		mutate(plan)
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMalformedOrExpiredPlansAreRefused(t *testing.T) {
	cases := map[string]func(map[string]any){
		"unknown field": func(p map[string]any) { p["extra"] = true },
		"wrong version": func(p map[string]any) { p["plan"] = 2 },
		"bad id":        func(p map[string]any) { p["id"] = "plan-7" },
		"expired":       func(p map[string]any) { p["expires_at"] = "2027-01-01T00:00:00Z" },
		"bad survey":    func(p map[string]any) { p["default"].(map[string]any)["survey"] = "always" },
		"negative device": func(p map[string]any) {
			p["devices"] = []any{map[string]any{"serial": "Z999ZZ00001", "resurvey": false, "cadence_hours": -1}}
		},
		"bad family": func(p map[string]any) {
			p["families"] = []any{map[string]any{"match": map[string]any{"sys_object_id": "x", "model": "", "firmware_token": ""}}}
		},
	}
	for name, mutate := range cases {
		if _, err := DecodePlan(planJSON(t, mutate), planNow); err == nil {
			t.Errorf("%s: plan accepted", name)
		}
	}
	if _, err := DecodePlan(append(planJSON(t, nil), make([]byte, MaxPlanBytes)...), planNow); err == nil {
		t.Error("an oversized plan is refused")
	}
	plan, err := DecodePlan(planJSON(t, nil), planNow)
	if err != nil || plan.Expired(planNow) || !plan.Expired(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)) || CompiledDefault().Expired(planNow) {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
}

func TestPlansOnlyNarrowAndCountRejectedSelectors(t *testing.T) {
	raw := planJSON(t, func(p map[string]any) {
		p["default"].(map[string]any)["channels"] = []string{"snmp", "telnet", "snmp"}
		p["families"] = []any{map[string]any{
			"match": map[string]any{"sys_object_id": "1.3.6.1.4.1.367.1.1", "model": "", "firmware_token": ""},
			"snmp": map[string]any{
				"walk": []string{
					"1.3.6.1.4.1.367.3.2.1.2.19.5.1", "1.3.6.1.4.1.367.3.2.1.6.1.1.9.0", "1.3.6.1.4.1.11.2.3", "1.3.6.1.2.1.4.20",
					"1.3.6.1.2.1.25.3.2", "x", "1.3.6.1.2.1.43.11.1.1", "1.3.6.1.2.1.1.1.0",
				},
				"skip": []string{"1.3.6.1.2.1.43.11.1.1.9", "y"},
			},
			"ipp":           map[string]any{"attributes": []string{"printer-serial-number", "printer-uuid", "requesting-user-name"}},
			"web":           map[string]any{"entries": []string{"ricoh.counter"}},
			"survey":        "skip",
			"cadence_hours": 6,
		}}
		p["devices"] = []any{map[string]any{"serial": "Z999ZZ00001", "resurvey": true, "cadence_hours": 12}}
	})
	plan, err := DecodePlan(raw, planNow)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Rejected != 15 {
		t.Fatalf("rejected = %d, want 15: 6 walks that add a read, a bad skip, 2 IPP attributes outside the daily set, a web entry, 2 faster cadences, a resurvey and 2 channels", plan.Rejected)
	}
	e := plan.For(Target{Serial: "Z999ZZ00001", SysObjectID: "1.3.6.1.4.1.367.1.1"}, []string{"snmp", "ipp", "web"}, true)
	if !slices.Equal(e.Channels, []string{"snmp"}) || e.Survey || e.Cadence != 24*time.Hour ||
		!slices.EqualFunc(e.Walks, []string{"1.3.6.1.2.1.43.11.1.1"}, func(a boundary.OID, b string) bool { return a.String() == b }) ||
		!slices.Equal(e.Gets, []string{"1.3.6.1.2.1.1.1.0"}) || len(e.Skips) != 1 ||
		!slices.Equal(e.IPP, []string{"printer-serial-number"}) || e.PlanID != plan.ID {
		t.Fatalf("effective = %+v", e)
	}
	other := plan.For(Target{SysObjectID: "1.3.6.1.4.1.1347.41"}, []string{"ipp"}, false)
	if len(other.Channels) != 0 || other.Survey || !slices.EqualFunc(other.Walks, DailyWalks, boundary.OID.Equal) || len(other.IPP) == 0 {
		t.Fatalf("the local switches narrow the plan further: %+v", other)
	}
}

func TestEveryPlanEffectStaysInsideTheCompiledDailyRead(t *testing.T) {
	plan, err := DecodePlan(planJSON(t, func(p map[string]any) {
		p["default"].(map[string]any)["cadence_hours"] = 1
		p["families"] = []any{map[string]any{
			"match": map[string]any{"sys_object_id": "1.3.6.1.4.1.367.1.1", "model": "", "firmware_token": ""},
			"snmp":  map[string]any{"walk": []string{"1.3.6.1.2.1.43", "1.3.6.1.2.1.1", "1.3.6.1.4.1.367.3.2.1.2", "1.3.6.1.2.1.43.5.1.1.16.1"}, "skip": []string{}},
			"ipp":   map[string]any{"attributes": []string{"printer-device-id", "printer-state"}},
		}}
	}), planNow)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Rejected != 4 {
		t.Fatalf("rejected = %d, want the hourly cadence, the enterprise walk, the extra Printer-MIB column and printer-device-id", plan.Rejected)
	}
	e := plan.For(Target{SysObjectID: "1.3.6.1.4.1.367.1.1"}, boundary.Channels, true)
	compiled := CompiledDefault().For(Target{SysObjectID: "1.3.6.1.4.1.367.1.1"}, boundary.Channels, true)
	for _, walk := range e.Walks {
		if !slices.ContainsFunc(compiled.Walks, walk.Under) {
			t.Errorf("plan walk %s is not part of the compiled daily read", walk)
		}
	}
	for _, get := range e.Gets {
		if !slices.Contains(compiled.Gets, get) {
			t.Errorf("plan get %s is not part of the compiled daily read", get)
		}
	}
	for _, name := range e.IPP {
		if !slices.Contains(compiled.IPP, name) {
			t.Errorf("plan IPP attribute %s is not part of the compiled daily read", name)
		}
	}
	if e.Cadence < compiled.Cadence || len(e.Walks) != len(DailyWalks) || !slices.Equal(e.IPP, []string{"printer-state"}) {
		t.Fatalf("effective = %+v", e)
	}
}

func TestFamiliesMatchMostSpecificallyAndDevicesRaiseTheCadence(t *testing.T) {
	family := func(model, firmware, walk string, cadence int) map[string]any {
		return map[string]any{
			"match":         map[string]any{"sys_object_id": "1.3.6.1.4.1.367.1.1", "model": model, "firmware_token": firmware},
			"snmp":          map[string]any{"walk": []string{walk}, "skip": []string{}},
			"cadence_hours": cadence,
		}
	}
	plan, err := DecodePlan(planJSON(t, func(p map[string]any) {
		p["families"] = []any{
			family("", "", "1.3.6.1.2.1.43.10.2.1", 0),
			family("MP 501", "", "1.3.6.1.2.1.43.11.1.1", 0),
			family("MP 501", "1.28", "1.3.6.1.2.1.43.10.2.1.4", 48),
		}
		p["devices"] = []any{map[string]any{"serial": "Z999ZZ00001", "resurvey": false, "cadence_hours": 72}}
	}), planNow)
	if err != nil || plan.Rejected != 0 {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	e := plan.For(Target{Serial: "Z999ZZ00001", SysObjectID: "1.3.6.1.4.1.367.1.1", Model: "mp 501", Firmware: "V1.28 build"}, boundary.Channels, true)
	if len(e.Walks) != 1 || e.Walks[0].String() != "1.3.6.1.2.1.43.10.2.1.4" || len(e.Gets) != 0 || e.Cadence != 72*time.Hour {
		t.Fatalf("effective = %+v", e)
	}
	e = plan.For(Target{Serial: "Z999ZZ00002", SysObjectID: "1.3.6.1.4.1.367.1.1", Model: "MP 501", Firmware: "2.00"}, boundary.Channels, true)
	if len(e.Walks) != 1 || e.Walks[0].String() != "1.3.6.1.2.1.43.11.1.1" || e.Cadence != 24*time.Hour {
		t.Fatalf("effective = %+v", e)
	}
	empty, err := DecodePlan(planJSON(t, func(p map[string]any) { p["default"].(map[string]any)["channels"] = []string{} }), planNow)
	if err != nil || len(empty.For(Target{}, boundary.Channels, true).Channels) != 0 {
		t.Fatalf("a valid empty plan is honoured: %+v, %v", empty, err)
	}
}

func TestCadenceFloorsDecideTheNextPass(t *testing.T) {
	now := planNow
	target := Target{Serial: "Z999ZZ00001", SysObjectID: "1.3.6.1.4.1.367.1.1", Firmware: "1.28"}
	e := CompiledDefault().For(target, boundary.Channels, true)
	cases := []struct {
		name   string
		state  DeviceState
		forced bool
		want   Decision
	}{
		{"never surveyed", DeviceState{}, false, Decision{Mode: ModeSurvey, Due: true}},
		{"resumes a cut survey", DeviceState{SysObjectID: target.SysObjectID, Firmware: "1.28", Cursor: "1.3.6.1.2.1.43.5", SurveyRunAt: now.Add(-25 * time.Hour)}, false,
			Decision{Mode: ModeSurvey, Cursor: "1.3.6.1.2.1.43.5", Due: true}},
		{"survey at most once a day", DeviceState{SysObjectID: target.SysObjectID, Firmware: "1.28", Cursor: "1.3.6.1.2.1.43.5", SurveyRunAt: now.Add(-time.Hour), ReadAt: now.Add(-time.Hour)}, false,
			Decision{Mode: ModeRead}},
		{"firmware change resurveys", DeviceState{SysObjectID: target.SysObjectID, Firmware: "1.27", SurveyDoneAt: now.Add(-48 * time.Hour), SurveyRunAt: now.Add(-48 * time.Hour)}, false,
			Decision{Mode: ModeSurvey, Due: true}},
		{"weekly survey floor", DeviceState{SysObjectID: target.SysObjectID, Firmware: "1.28", SurveyDoneAt: now.Add(-8 * 24 * time.Hour), SurveyRunAt: now.Add(-8 * 24 * time.Hour)}, false,
			Decision{Mode: ModeSurvey, Due: true}},
		{"fragile waits", DeviceState{FragileUntil: now.Add(time.Hour), ReadAt: now.Add(-25 * time.Hour)}, false, Decision{Mode: ModeRead, Due: true}},
		{"daily read", DeviceState{SysObjectID: target.SysObjectID, Firmware: "1.28", SurveyDoneAt: now.Add(-48 * time.Hour), SurveyRunAt: now.Add(-48 * time.Hour), ReadAt: now.Add(-23 * time.Hour)}, false,
			Decision{Mode: ModeRead}},
		{"forced hourly floor", DeviceState{SysObjectID: target.SysObjectID, Firmware: "1.28", SurveyDoneAt: now.Add(-48 * time.Hour), SurveyRunAt: now.Add(-48 * time.Hour), ReadAt: now.Add(-30 * time.Minute)}, true,
			Decision{Mode: ModeForced}},
		{"forced after an hour", DeviceState{SysObjectID: target.SysObjectID, Firmware: "1.28", SurveyDoneAt: now.Add(-48 * time.Hour), SurveyRunAt: now.Add(-48 * time.Hour), ReadAt: now.Add(-2 * time.Hour), ForcedAt: now.Add(-2 * time.Hour)}, true,
			Decision{Mode: ModeForced, Due: true}},
	}
	for _, c := range cases {
		if got := c.state.Next(target, e, c.forced, now); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	plan, err := DecodePlan(planJSON(t, func(p map[string]any) {
		p["devices"] = []any{map[string]any{"serial": target.Serial, "resurvey": true, "cadence_hours": 0}}
	}), now)
	if err != nil {
		t.Fatal(err)
	}
	state := DeviceState{SysObjectID: target.SysObjectID, Firmware: "1.28", SurveyDoneAt: now.Add(-48 * time.Hour), SurveyRunAt: now.Add(-48 * time.Hour), ReadAt: now.Add(-23 * time.Hour)}
	if got := state.Next(target, plan.For(target, boundary.Channels, true), false, now); got != (Decision{Mode: ModeRead}) || plan.Rejected != 1 {
		t.Fatalf("a plan asking to resurvey a device = %+v, rejected %d; the survey stays weekly", got, plan.Rejected)
	}
}

func TestStateStorePersistsAndPurges(t *testing.T) {
	dir := t.TempDir()
	store := OpenStore(dir)
	store.Put("ricoh\x00Z999ZZ00001", DeviceState{Cursor: "1.3.6.1.2.1.43", SeenAt: planNow})
	store.Put("ricoh\x00Z999ZZ00002", DeviceState{SeenAt: planNow.Add(-200 * 24 * time.Hour)})
	if err := store.Save(planNow); err != nil {
		t.Fatal(err)
	}
	reopened := OpenStore(dir)
	if reopened.Get("ricoh\x00Z999ZZ00001").Cursor != "1.3.6.1.2.1.43" || !reopened.Get("ricoh\x00Z999ZZ00002").SeenAt.IsZero() {
		t.Fatalf("reopened = %+v", reopened.devices)
	}
	if err := reopened.Purge(); err != nil {
		t.Fatal(err)
	}
	if OpenStore(dir).Get("ricoh\x00Z999ZZ00001").Cursor != "" {
		t.Fatal("purge removes the state file")
	}
	if _, err := filepath.Glob(filepath.Join(dir, StateFile)); err != nil {
		t.Fatal(err)
	}
	if err := OpenStore("").Save(planNow); err != nil {
		t.Fatal(err)
	}
}
