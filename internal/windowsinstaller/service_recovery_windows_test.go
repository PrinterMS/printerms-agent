//go:build windows

package windowsinstaller

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc/mgr"
)

type recordingRecoveryActionsService struct {
	resetCalls int
	setCalls   int
	actions    []mgr.RecoveryAction
	period     uint32
	resetErr   error
	setErr     error
}

func (service *recordingRecoveryActionsService) ResetRecoveryActions() error {
	service.resetCalls++
	return service.resetErr
}

func (service *recordingRecoveryActionsService) SetRecoveryActions(actions []mgr.RecoveryAction, period uint32) error {
	service.setCalls++
	service.actions = actions
	service.period = period
	return service.setErr
}

func TestSetServiceRecoveryActionsUsesSCMResetForEmptyPolicy(t *testing.T) {
	service := &recordingRecoveryActionsService{}
	if err := setServiceRecoveryActions(service, nil, 0); err != nil {
		t.Fatal(err)
	}
	if service.resetCalls != 1 || service.setCalls != 0 {
		t.Fatalf("recovery calls = reset %d, set %d; want reset only", service.resetCalls, service.setCalls)
	}
}

func TestSetServiceRecoveryActionsPreservesConfiguredPolicy(t *testing.T) {
	actions := []mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}
	service := &recordingRecoveryActionsService{}
	if err := setServiceRecoveryActions(service, actions, 60); err != nil {
		t.Fatal(err)
	}
	if service.resetCalls != 0 || service.setCalls != 1 || service.period != 60 || len(service.actions) != 1 {
		t.Fatalf("recovery calls = reset %d, set %d, period %d, actions %d", service.resetCalls, service.setCalls, service.period, len(service.actions))
	}
}

func TestSetServiceRecoveryActionsPropagatesResetFailure(t *testing.T) {
	want := errors.New("reset failed")
	service := &recordingRecoveryActionsService{resetErr: want}
	if err := setServiceRecoveryActions(service, []mgr.RecoveryAction{}, 0); !errors.Is(err, want) {
		t.Fatalf("reset error = %v, want %v", err, want)
	}
}
