//go:build windows

// ADR-0103
package selfremove

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows/svc"
)

var errWindowsHelperNotSystem = errors.New("Windows decommission helper must run as LocalSystem")

const (
	windowsHelperExitIdentity uint32 = 10 + iota
	windowsHelperExitRequest
	windowsHelperExitAcceptance
	windowsHelperExitCommit
	windowsHelperExitCleanup
	windowsHelperExitArmed
)

type windowsHelperError struct {
	code uint32
	err  error
}

func (e *windowsHelperError) Error() string { return e.err.Error() }
func (e *windowsHelperError) Unwrap() error { return e.err }

func helperFailure(code uint32, err error) error {
	return &windowsHelperError{code: code, err: err}
}

type windowsHelperHandler struct{ plan Plan }

func RunPrivilegedHelper(p Plan) error {
	validated, err := validatePlan(p)
	if err != nil {
		return err
	}
	return svc.Run(windowsHelperService, windowsHelperHandler{plan: validated})
}

func (h windowsHelperHandler) Execute(_ []string, changes <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: uint32((windowsHelperWait + windowsStageWait).Milliseconds())}
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	done := make(chan error, 1)
	go func() { done <- runWindowsPrivilegedHelper(h.plan) }()
	for {
		select {
		case err := <-done:
			status <- svc.Status{State: svc.StopPending, WaitHint: 5000}
			if err != nil {
				var helperErr *windowsHelperError
				if errors.As(err, &helperErr) {
					return true, helperErr.code
				}
				return true, 1
			}
			return false, 0
		case change := <-changes:
			switch change.Cmd {
			case svc.Interrogate:
				status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: uint32(windowsHelperWait.Milliseconds())}
			}
		}
	}
}

func runWindowsPrivilegedHelper(p Plan) error {
	if !currentProcessIsLocalSystem() {
		return helperFailure(windowsHelperExitIdentity, errWindowsHelperNotSystem)
	}
	paths := windowsProtocolPaths(p.DataDir)
	if err := validateWindowsHelperRequest(paths); err != nil {
		return helperFailure(windowsHelperExitRequest, err)
	}
	if err := writeSystemWindowsMarker(paths.accepted); err != nil {
		return helperFailure(windowsHelperExitAcceptance, err)
	}
	if err := waitForWindowsMarker(paths.commit, windowsHelperWait, collectorOwnsWindowsMarker); err != nil {
		_ = removeWindowsProtocol(paths)
		return helperFailure(windowsHelperExitCommit, err)
	}
	if err := stageWindowsCleanup(p); err != nil {
		return helperFailure(windowsHelperExitCleanup, err)
	}
	if err := writeSystemWindowsMarker(paths.armed); err != nil {
		return helperFailure(windowsHelperExitArmed, err)
	}
	time.Sleep(12 * time.Second)
	return nil
}

func removeWindowsProtocol(paths windowsMarkerPaths) error {
	for _, path := range []string{paths.accepted, paths.request, paths.pending, paths.commit, paths.armed} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
