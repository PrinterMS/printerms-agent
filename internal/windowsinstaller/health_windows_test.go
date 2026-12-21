//go:build windows

package windowsinstaller

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestAgentHealthStabilityRequiresSameProcessForStablePeriod(t *testing.T) {
	t.Parallel()

	startedAt := time.Unix(100, 0)
	stability := agentHealthStability{expectedProcessID: 42}
	status := svc.Status{State: svc.Running, ProcessId: 42}

	assertHealthObservation(t, &stability, startedAt, status, true, false)
	assertHealthObservation(t, &stability, startedAt.Add(healthStablePeriod-time.Nanosecond), status, true, false)
	assertHealthObservation(t, &stability, startedAt.Add(healthStablePeriod), status, true, true)
}

func TestAgentHealthStabilityResetsWhenServiceIsNotRunning(t *testing.T) {
	t.Parallel()

	startedAt := time.Unix(200, 0)
	stability := agentHealthStability{expectedProcessID: 42}
	running := svc.Status{State: svc.Running, ProcessId: 42}
	startPending := svc.Status{State: svc.StartPending, ProcessId: 42}

	assertHealthObservation(t, &stability, startedAt, running, true, false)
	assertHealthObservation(t, &stability, startedAt.Add(healthStablePeriod), startPending, true, false)
	assertHealthObservation(t, &stability, startedAt.Add(2*healthStablePeriod), running, true, false)
	assertHealthObservation(t, &stability, startedAt.Add(3*healthStablePeriod), running, true, true)
}

func TestAgentHealthStabilityRejectsStoppedService(t *testing.T) {
	t.Parallel()

	stability := agentHealthStability{expectedProcessID: 42}
	status := svc.Status{State: svc.Stopped, Win32ExitCode: 1067}
	if healthy, err := stability.observe(time.Unix(300, 0), status, true); err == nil || healthy {
		t.Fatalf("stopped service observation = healthy %t, error %v", healthy, err)
	}
}

func TestAgentHealthStabilityRejectsProcessReplacement(t *testing.T) {
	t.Parallel()

	stability := agentHealthStability{expectedProcessID: 42}
	status := svc.Status{State: svc.Running, ProcessId: 84}
	if healthy, err := stability.observe(time.Unix(400, 0), status, true); err == nil || healthy {
		t.Fatalf("replacement process observation = healthy %t, error %v", healthy, err)
	}
}

func TestAgentHealthStabilityResetsWhenHeartbeatMarkerIsInvalid(t *testing.T) {
	t.Parallel()

	startedAt := time.Unix(500, 0)
	stability := agentHealthStability{expectedProcessID: 42}
	status := svc.Status{State: svc.Running, ProcessId: 42}

	assertHealthObservation(t, &stability, startedAt, status, true, false)
	assertHealthObservation(t, &stability, startedAt.Add(healthStablePeriod), status, false, false)
	assertHealthObservation(t, &stability, startedAt.Add(2*healthStablePeriod), status, true, false)
	assertHealthObservation(t, &stability, startedAt.Add(3*healthStablePeriod), status, true, true)
}

func TestAuthenticatedHeartbeatMarkerMustBeNonemptyRegularFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	missing := filepath.Join(root, "missing")
	if authenticatedHeartbeatMarkerIsSafe(missing) {
		t.Fatal("missing heartbeat marker was accepted")
	}

	empty := filepath.Join(root, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if authenticatedHeartbeatMarkerIsSafe(empty) {
		t.Fatal("empty heartbeat marker was accepted")
	}

	directory := filepath.Join(root, "directory")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if authenticatedHeartbeatMarkerIsSafe(directory) {
		t.Fatal("directory heartbeat marker was accepted")
	}

	valid := filepath.Join(root, "valid")
	if err := os.WriteFile(valid, []byte("authenticated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !authenticatedHeartbeatMarkerIsSafe(valid) {
		t.Fatal("nonempty regular heartbeat marker was rejected")
	}
}

func assertHealthObservation(
	t *testing.T,
	stability *agentHealthStability,
	now time.Time,
	status svc.Status,
	markerHealthy bool,
	wantHealthy bool,
) {
	t.Helper()
	healthy, err := stability.observe(now, status, markerHealthy)
	if err != nil {
		t.Fatal(err)
	}
	if healthy != wantHealthy {
		t.Fatalf("health observation = %t, want %t", healthy, wantHealthy)
	}
}
