package agent

import (
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
)

func at(t *testing.T, s string) time.Time {
	t.Helper()
	ts, err := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
	if err != nil {
		t.Fatalf("bad test time %q: %v", s, err)
	}
	return ts
}

func TestNextScheduledRun(t *testing.T) {
	day := 24 * time.Hour
	cases := []struct {
		name     string
		last     string
		interval time.Duration
		time     string
		want     string
	}{
		{"boot before the report time fires the same day", "2026-07-06 10:00", day, "12:00", "2026-07-06 12:00"},
		{"boot after the report time waits for tomorrow", "2026-07-06 13:00", day, "12:00", "2026-07-07 12:00"},
		{"steady state daily advances one day", "2026-07-06 12:00", day, "12:00", "2026-07-07 12:00"},
		{"three-day cadence fires on day three", "2026-07-06 12:00", 3 * day, "12:00", "2026-07-09 12:00"},
		{"three-day cadence from an off-time boot", "2026-07-06 15:30", 3 * day, "12:00", "2026-07-09 12:00"},
		{"three-day cadence before report time still advances three dates", "2026-07-06 08:00", 3 * day, "12:00", "2026-07-09 12:00"},
		{"midnight report time", "2026-07-06 00:00", day, "00:00", "2026-07-07 00:00"},
		{"end-of-day report time", "2026-07-06 08:00", day, "23:59", "2026-07-06 23:59"},
		{"non-whole-day cadence rounds to days", "2026-07-06 12:00", 30 * time.Hour, "12:00", "2026-07-07 12:00"},
	}
	for _, tc := range cases {
		hh, mm, ok := parseReportTime(tc.time)
		if !ok {
			t.Fatalf("%s: bad report time %q", tc.name, tc.time)
		}
		got := nextScheduledRun(at(t, tc.last), tc.interval, hh, mm)
		if want := at(t, tc.want); !got.Equal(want) {
			t.Errorf("%s: nextScheduledRun = %s, want %s", tc.name, got.Format("2006-01-02 15:04"), want.Format("2006-01-02 15:04"))
		}
	}
}

func TestNextScheduledRunUsesCalendarDaysAcrossDST(t *testing.T) {
	location, err := time.LoadLocation("Europe/Budapest")
	if err != nil {
		t.Fatalf("load timezone: %v", err)
	}
	tests := []struct {
		name string
		last time.Time
		want time.Time
	}{
		{
			name: "spring forward does not add a calendar day",
			last: time.Date(2026, time.March, 28, 8, 0, 0, 0, location),
			want: time.Date(2026, time.March, 30, 8, 0, 0, 0, location),
		},
		{
			name: "fall back does not remove a calendar day",
			last: time.Date(2026, time.October, 24, 8, 0, 0, 0, location),
			want: time.Date(2026, time.October, 26, 8, 0, 0, 0, location),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := nextScheduledRun(test.last, 48*time.Hour, 8, 0)
			if !got.Equal(test.want) {
				t.Fatalf("nextScheduledRun() = %s, want %s", got, test.want)
			}
		})
	}
}

func TestParseReportTime(t *testing.T) {
	valid := map[string][2]int{
		"00:00": {0, 0}, "06:00": {6, 0}, "12:30": {12, 30}, "23:59": {23, 59}, "9:15": {9, 15}, " 08:05 ": {8, 5},
	}
	for in, want := range valid {
		hh, mm, ok := parseReportTime(in)
		if !ok || hh != want[0] || mm != want[1] {
			t.Errorf("parseReportTime(%q) = %d:%d ok=%v, want %d:%d", in, hh, mm, ok, want[0], want[1])
		}
	}
	for _, in := range []string{"", "24:00", "12:60", "12", "12:5", "1230", "ab:cd", "-1:00", "12:00:00"} {
		if _, _, ok := parseReportTime(in); ok {
			t.Errorf("parseReportTime(%q) accepted, want rejection", in)
		}
	}
}

func TestTierNextRunSchedulePrecedence(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{}
	a.cfg.Intervals.CountersMinutes = 1440
	a.cfg.Intervals.StatusMinutes = 15
	last := at(t, "2026-07-06 08:00")

	if got := a.tierNextRun(tierCounters, true)(last); !got.Equal(at(t, "2026-07-06 10:00")) {
		t.Fatalf("without report_time counters must default to 10:00, got %s", got)
	}

	a.cfg.Intervals.ReportTime = "12:00"
	if got := a.tierNextRun(tierCounters, true)(last); !got.Equal(at(t, "2026-07-06 12:00")) {
		t.Fatalf("local report_time not applied: %s", got)
	}

	a.applyRemoteConfig(client.RemoteConfig{Intervals: &client.RemoteIntervals{CountersMinutes: 1440, ReportTime: "18:45"}})
	if got := a.tierNextRun(tierCounters, true)(last); !got.Equal(at(t, "2026-07-06 18:45")) {
		t.Fatalf("remote report_time must beat local: %s", got)
	}

	if got := a.tierNextRun(tierStatus, false)(last); !got.Equal(last.Add(15 * time.Minute)) {
		t.Fatalf("status tier must ignore report_time: %s", got)
	}
}

func TestTierNextRunUsesConfiguredTimezone(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{}
	a.cfg.Intervals.CountersMinutes = 1440
	a.cfg.Intervals.ReportTime = "08:00"
	a.cfg.Intervals.Timezone = "Europe/Budapest"

	last := time.Date(2026, 7, 6, 5, 0, 0, 0, time.UTC)
	got := a.tierNextRun(tierCounters, true)(last)
	want := time.Date(2026, 7, 6, 6, 0, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("timezone-aware next run = %s, want %s", got, want)
	}
}
