package windowsinstaller

import "testing"

func TestIsRepairComparesTheNumericCore(t *testing.T) {
	cases := []struct {
		candidate, installed string
		want                 bool
	}{
		{"1.11.0", "v1.11.0", true},
		{"v1.11.0-rc.1", "v1.11.0", true},
		{"1.12.0", "v1.11.0", false},
		{"1.10.0", "v1.11.0", false},
		{"not-a-version", "v1.11.0", false},
	}
	for _, tc := range cases {
		if got := isRepair(tc.candidate, tc.installed); got != tc.want {
			t.Errorf("isRepair(%q, %q) = %v, want %v", tc.candidate, tc.installed, got, tc.want)
		}
	}
}
