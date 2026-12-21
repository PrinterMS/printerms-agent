//go:build windows

package windowsinstaller

import (
	"os"
	"testing"
)

// ADR-0127
func TestPinWebViewEnvironmentOverridesInheritedValues(t *testing.T) {
	for _, variable := range webViewOverrideEnvironment {
		t.Setenv(variable[0], `C:\Users\Public\planted`)
	}
	if err := pinWebViewEnvironment(); err != nil {
		t.Fatal(err)
	}
	for _, variable := range webViewOverrideEnvironment {
		value, present := os.LookupEnv(variable[0])
		if !present || value != variable[1] {
			t.Errorf("%s = %q (present %v), want %q", variable[0], value, present, variable[1])
		}
	}
}
