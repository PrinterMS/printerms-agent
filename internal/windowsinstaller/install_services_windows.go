//go:build windows

package windowsinstaller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var (
	agentServiceNames  = []string{CollectorServiceName, RemovalServiceName, UpdateServiceName}
	helperServiceNames = []string{RemovalServiceName, UpdateServiceName}
)

func stopService(service *mgr.Service, timeout time.Duration) error {
	status, err := service.Query()
	if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return nil
	}
	if err != nil {
		return err
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		_, err = service.Control(svc.Stop)
		if err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err = service.Query()
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) || (err == nil && status.State == svc.Stopped) {
			return nil
		}
		time.Sleep(servicePollPeriod)
	}
	return fmt.Errorf("service did not stop within %s", timeout)
}

func startCollector(manager *mgr.Mgr) (uint32, error) {
	service, err := manager.OpenService(CollectorServiceName)
	if err != nil {
		return 0, err
	}
	defer func() { _ = service.Close() }()
	if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return 0, err
	}
	deadline := time.Now().Add(serviceStartTimeout)
	for time.Now().Before(deadline) {
		status, queryErr := service.Query()
		if queryErr == nil && status.State == svc.Running && status.ProcessId != 0 {
			return status.ProcessId, nil
		}
		if queryErr == nil && status.State == svc.Stopped {
			return 0, fmt.Errorf("service stopped with Windows exit code %d", status.Win32ExitCode)
		}
		time.Sleep(servicePollPeriod)
	}
	return 0, errors.New("service did not reach the running state with a process ID")
}

type agentHealthStability struct {
	expectedProcessID uint32
	healthySince      time.Time
}

func (stability *agentHealthStability) observe(now time.Time, status svc.Status, markerHealthy bool) (bool, error) {
	if status.ProcessId != 0 && status.ProcessId != stability.expectedProcessID {
		return false, fmt.Errorf("service process changed before installation health was proven (expected PID %d, observed PID %d)", stability.expectedProcessID, status.ProcessId)
	}
	if status.State == svc.Stopped {
		return false, fmt.Errorf("service stopped before its first authenticated heartbeat (Windows exit %d)", status.Win32ExitCode)
	}
	if status.State != svc.Running || status.ProcessId != stability.expectedProcessID || !markerHealthy {
		stability.healthySince = time.Time{}
		return false, nil
	}
	if stability.healthySince.IsZero() {
		stability.healthySince = now
	}
	return !now.Before(stability.healthySince.Add(healthStablePeriod)), nil
}

func authenticatedHeartbeatMarkerIsSafe(markerPath string) bool {
	info, err := os.Lstat(markerPath)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 &&
		info.Size() > 0 && !pathIsReparsePoint(markerPath)
}

func waitForHealthyAgent(ctx context.Context, manager *mgr.Mgr, paths Paths, expectedProcessID uint32) error {
	if expectedProcessID == 0 {
		return errors.New("service health cannot be proven without the started process ID")
	}
	deadline := time.NewTimer(healthCheckTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(servicePollPeriod)
	defer ticker.Stop()
	markerPath := filepath.Join(paths.DataDir, "last_authenticated_heartbeat")
	stability := agentHealthStability{expectedProcessID: expectedProcessID}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("authenticated heartbeat did not arrive within %s", healthCheckTimeout)
		case <-ticker.C:
			service, err := manager.OpenService(CollectorServiceName)
			if err != nil {
				return err
			}
			status, queryErr := service.Query()
			_ = service.Close()
			if queryErr != nil {
				return queryErr
			}
			healthy, healthErr := stability.observe(time.Now(), status, authenticatedHeartbeatMarkerIsSafe(markerPath))
			if healthErr != nil {
				return healthErr
			}
			if healthy {
				return nil
			}
		}
	}
}
