//go:build windows

package selfremove

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestCreateSecureWorkspaceCreatesDedicatedDirectory(t *testing.T) {
	workspace, err := createSecureWorkspace()
	if err != nil {
		t.Fatalf("createSecureWorkspace: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workspace) })

	if !pathContains(os.TempDir(), workspace) || samePath(os.TempDir(), workspace) {
		t.Fatalf("workspace %q is not a dedicated child of %q", workspace, os.TempDir())
	}
}

func TestCopyExecutableCopiesExactContent(t *testing.T) {
	base := t.TempDir()
	sourcePath := filepath.Join(base, "source.exe")
	destinationPath := filepath.Join(base, "destination.exe")
	content := []byte("signed-agent-content")
	if err := os.WriteFile(sourcePath, content, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	if err := copyExecutable(sourcePath, destinationPath); err != nil {
		t.Fatalf("copyExecutable: %v", err)
	}
	copied, err := os.ReadFile(destinationPath)
	if err != nil {
		t.Fatalf("read destination: %v", err)
	}
	if string(copied) != string(content) {
		t.Fatalf("copied content = %q, want %q", copied, content)
	}
}

func TestWaitForMarkerAuthenticatesNonce(t *testing.T) {
	markerPath := filepath.Join(t.TempDir(), "ready")
	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = os.WriteFile(markerPath, []byte(strings.Repeat("b", 64)+"\n"), 0o600)
	}()

	if err := waitForMarker(markerPath, strings.Repeat("b", 64), time.Second); err != nil {
		t.Fatalf("waitForMarker: %v", err)
	}
}

func TestWaitForMarkerRejectsWrongNonce(t *testing.T) {
	markerPath := filepath.Join(t.TempDir(), "ready")
	if err := os.WriteFile(markerPath, []byte(strings.Repeat("c", 64)), 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}

	err := waitForMarker(markerPath, strings.Repeat("d", 64), time.Second)

	if err == nil || !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("wait error = %v, want authentication failure", err)
	}
}

func TestRemoveTargetWithRetryRemovesDirectoryTree(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(filepath.Join(dataDir, "queue"), 0o700); err != nil {
		t.Fatalf("create state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "queue", "outbox.db"), []byte("queue"), 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}

	if err := removeTargetWithRetry(cleanupTarget{label: "data", path: dataDir, recursive: true}); err != nil {
		t.Fatalf("removeTargetWithRetry: %v", err)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("data directory still exists: %v", err)
	}
}

func TestServiceGuardDisablesRecoveryRestoresConfigurationAndDeletesService(t *testing.T) {
	manager, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip("test requires permission to create a temporary Windows service")
	}
	if err != nil {
		t.Fatalf("connect to SCM: %v", err)
	}
	defer func() { _ = manager.Disconnect() }()
	nonce, err := randomNonce()
	if err != nil {
		t.Fatalf("randomNonce: %v", err)
	}
	serviceName := "printerms-cleanup-test-" + nonce[:12]
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	service, err := manager.CreateService(serviceName, executable, mgr.Config{
		DisplayName: serviceName,
		StartType:   mgr.StartAutomatic,
	})
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip("test requires permission to create a temporary Windows service")
	}
	if err != nil {
		t.Fatalf("create service: %v", err)
	}
	t.Cleanup(func() {
		cleanupManager, connectErr := mgr.Connect()
		if connectErr != nil {
			return
		}
		defer func() { _ = cleanupManager.Disconnect() }()
		if cleanupService, openErr := cleanupManager.OpenService(serviceName); openErr == nil {
			_ = cleanupService.Delete()
			_ = cleanupService.Close()
		}
	})
	if err := service.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: time.Second}}, 60); err != nil {
		t.Fatalf("set recovery action: %v", err)
	}
	if err := service.Close(); err != nil {
		t.Fatalf("close created service: %v", err)
	}

	guard, err := lockDownService(serviceName)
	if err != nil {
		t.Fatalf("lockDownService: %v", err)
	}
	configuration, err := guard.service.Config()
	if err != nil {
		t.Fatalf("read disabled configuration: %v", err)
	}
	if configuration.StartType != mgr.StartDisabled {
		t.Fatalf("start type = %d, want disabled", configuration.StartType)
	}
	actions, err := guard.service.RecoveryActions()
	if err != nil {
		t.Fatalf("read cleared recovery actions: %v", err)
	}
	if len(actions) != 0 {
		t.Fatalf("recovery actions = %+v, want none", actions)
	}

	guard.Restore(nil)
	configuration, err = guard.service.Config()
	if err != nil {
		t.Fatalf("read restored configuration: %v", err)
	}
	if configuration.StartType != mgr.StartAutomatic {
		t.Fatalf("restored start type = %d, want automatic", configuration.StartType)
	}
	actions, err = guard.service.RecoveryActions()
	if err != nil {
		t.Fatalf("read restored recovery actions: %v", err)
	}
	if len(actions) != 1 || actions[0].Type != mgr.ServiceRestart {
		t.Fatalf("restored recovery actions = %+v, want one restart", actions)
	}
	if err := guard.StopAndDelete(); err != nil {
		t.Fatalf("StopAndDelete: %v", err)
	}
}
