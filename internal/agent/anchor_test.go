package agent

import (
	"testing"
	"time"
)

func TestShouldFireAnchor(t *testing.T) {
	at := func(y int, m time.Month, d int) time.Time {
		return time.Date(y, m, d, 12, 0, 0, 0, time.Local)
	}
	cases := []struct {
		name      string
		now       time.Time
		anchorDay int
		last      string
		wantFire  bool
		wantMonth string
	}{
		{"before anchor day", at(2026, time.June, 10), 28, "", false, "2026-06"},
		{"on anchor day", at(2026, time.June, 28), 28, "", true, "2026-06"},
		{"after anchor day catches up", at(2026, time.June, 30), 28, "", true, "2026-06"},
		{"already fired this month", at(2026, time.June, 30), 28, "2026-06", false, "2026-06"},
		{"fired last month, new month before day", at(2026, time.July, 5), 28, "2026-06", false, "2026-07"},
		{"zero anchor defaults to 28", at(2026, time.June, 28), 0, "", true, "2026-06"},
		{"day 31 clamps to Feb 28 and fires", at(2026, time.February, 28), 31, "", true, "2026-02"},
		{"day 31 in Feb not reached yet", at(2026, time.February, 27), 31, "", false, "2026-02"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fire, month := shouldFireAnchor(tc.now, tc.anchorDay, tc.last)
			if fire != tc.wantFire || month != tc.wantMonth {
				t.Fatalf("shouldFireAnchor(%s, %d, %q) = (%v, %q); want (%v, %q)",
					tc.now.Format(time.DateOnly), tc.anchorDay, tc.last, fire, month, tc.wantFire, tc.wantMonth)
			}
		})
	}
}
