//go:build windows

package windowsinstaller

import (
	"errors"
	"testing"
)

type serviceRestorationCalls struct {
	configuration int
	recovery      int
	recoveryFlag  int
	security      int
	start         int
	close         int
}

func testServiceRestoration(name, failingStep string, calls *serviceRestorationCalls) previousServiceRestoration {
	step := func(stepName string, count *int) func() error {
		return func() error {
			*count++
			if failingStep == stepName {
				return errors.New("injected restoration failure")
			}
			return nil
		}
	}
	return previousServiceRestoration{
		name:                name,
		wasRunning:          true,
		updateConfiguration: step("configuration", &calls.configuration),
		restoreRecovery:     step("recovery", &calls.recovery),
		restoreRecoveryFlag: step("recovery_flag", &calls.recoveryFlag),
		restoreSecurity:     step("security", &calls.security),
		start:               step("start", &calls.start),
		close:               step("close", &calls.close),
	}
}

func TestExecutePreviousServiceRestorationsBlocksRestartAfterAnyRestoreFailure(t *testing.T) {
	for _, failingStep := range []string{"configuration", "recovery", "recovery_flag", "security"} {
		t.Run(failingStep, func(t *testing.T) {
			var calls serviceRestorationCalls
			restoration := testServiceRestoration(CollectorServiceName, failingStep, &calls)
			restoreErrors := executePreviousServiceRestorations([]previousServiceRestoration{restoration}, true, nil)

			if len(restoreErrors) == 0 {
				t.Fatal("injected service restoration failure was not returned")
			}
			if calls.start != 0 {
				t.Fatalf("previous service started %d time(s) after %s restoration failed", calls.start, failingStep)
			}
			if calls.close != 1 {
				t.Fatalf("service handle close count = %d, want 1", calls.close)
			}
		})
	}
}

func TestExecutePreviousServiceRestorationsBlocksAllRestartsAfterEarlierFailure(t *testing.T) {
	var collectorCalls serviceRestorationCalls
	var helperCalls serviceRestorationCalls
	restorations := []previousServiceRestoration{
		testServiceRestoration(CollectorServiceName, "", &collectorCalls),
		testServiceRestoration(UpdateServiceName, "security", &helperCalls),
	}

	restoreErrors := executePreviousServiceRestorations(restorations, true, []error{errors.New("filesystem restore failed")})
	if len(restoreErrors) != 2 {
		t.Fatalf("restore error count = %d, want 2", len(restoreErrors))
	}
	if collectorCalls.start != 0 || helperCalls.start != 0 {
		t.Fatalf("services started after an earlier restore failure: collector=%d helper=%d", collectorCalls.start, helperCalls.start)
	}
	if collectorCalls.close != 1 || helperCalls.close != 1 {
		t.Fatalf("service handles were not closed exactly once: collector=%d helper=%d", collectorCalls.close, helperCalls.close)
	}
}

func TestExecutePreviousServiceRestorationsStartsOnlyAfterCompleteRestore(t *testing.T) {
	var calls serviceRestorationCalls
	restoration := testServiceRestoration(CollectorServiceName, "", &calls)

	restoreErrors := executePreviousServiceRestorations([]previousServiceRestoration{restoration}, true, nil)
	if len(restoreErrors) != 0 {
		t.Fatalf("complete restoration returned errors: %v", errors.Join(restoreErrors...))
	}
	if calls.start != 1 || calls.close != 1 {
		t.Fatalf("successful restoration calls: start=%d close=%d, want 1 each", calls.start, calls.close)
	}
}
