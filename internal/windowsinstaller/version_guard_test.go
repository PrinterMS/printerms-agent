package windowsinstaller

import "testing"

func TestRejectSemverDowngrade(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		candidate string
		installed string
		wantError bool
	}{
		{name: "newer", candidate: "1.3.1", installed: "v1.0.8"},
		{name: "equal", candidate: "v1.3.1", installed: "1.3.1"},
		{name: "older", candidate: "v1.0.8", installed: "v1.3.1", wantError: true},
		{name: "prerelease below stable", candidate: "v1.3.1-rc.1", installed: "v1.3.1", wantError: true},
		{name: "newer prerelease", candidate: "v1.3.1-rc.2", installed: "v1.3.1-rc.1"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := rejectSemverDowngrade(test.candidate, test.installed)
			if (err != nil) != test.wantError {
				t.Fatalf("rejectSemverDowngrade() error = %v, wantError %v", err, test.wantError)
			}
		})
	}
}

func TestRejectCoreVersionDowngrade(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		candidate       string
		installedCore   string
		hasExactVersion bool
		wantError       bool
	}{
		{name: "newer core", candidate: "v1.4.0", installedCore: "v1.3.9"},
		{name: "older core", candidate: "v1.2.9", installedCore: "v1.3.0", wantError: true},
		{name: "stable equal legacy core", candidate: "v1.3.1", installedCore: "v1.3.1"},
		{name: "prerelease equal unknown legacy", candidate: "v1.3.1-rc.2", installedCore: "v1.3.1", wantError: true},
		{name: "prerelease exact version exists", candidate: "v1.3.1-rc.2", installedCore: "v1.3.1", hasExactVersion: true},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := rejectCoreVersionDowngrade(test.candidate, test.installedCore, test.hasExactVersion)
			if (err != nil) != test.wantError {
				t.Fatalf("rejectCoreVersionDowngrade() error = %v, wantError %v", err, test.wantError)
			}
		})
	}
}
