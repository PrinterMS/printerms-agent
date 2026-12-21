//go:build linux

package selfremove

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStageSystemdHelperUsesTwoPhaseFixedMarkers(t *testing.T) {
	runtimeDir := t.TempDir()
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := protocolPaths(runtimeDir)
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(paths.request); err == nil {
				_ = writeMarker(paths.accepted, 0o400)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	platform, err := stagePrivilegedHelperAt(runtimeDir, time.Second, uint32(os.Geteuid()))
	if err != nil {
		t.Fatalf("stagePrivilegedHelperAt: %v", err)
	}
	<-done
	if !platform.helperStopsProcess {
		t.Fatal("systemd helper must own the intentional service stop")
	}
	if _, err := os.Stat(paths.commit); !os.IsNotExist(err) {
		t.Fatal("commit marker exists before Commit")
	}
	if err := platform.commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if info, err := os.Stat(paths.commit); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("committed marker = %v, %v", info, err)
	}
	if _, err := os.Stat(paths.pending); !os.IsNotExist(err) {
		t.Fatal("pending marker survived atomic commit")
	}
}

func TestStageSystemdHelperRejectsUntrustedAcceptanceMarker(t *testing.T) {
	runtimeDir := t.TempDir()
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := protocolPaths(runtimeDir)
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(paths.request); err == nil {
				_ = writeMarker(paths.accepted, 0o600)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	if _, err := stagePrivilegedHelperAt(runtimeDir, 50*time.Millisecond, uint32(os.Geteuid())); err == nil {
		t.Fatal("writable acceptance marker was trusted")
	}
	<-done
}

func TestStageSystemdHelperRejectsWrongRuntimeMode(t *testing.T) {
	runtimeDir := t.TempDir()
	if err := os.Chmod(runtimeDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := stagePrivilegedHelperAt(runtimeDir, time.Millisecond, uint32(os.Geteuid())); err == nil {
		t.Fatal("group-accessible runtime directory was accepted")
	}
}

func TestValidateHelperRequestRejectsSymlinkMarker(t *testing.T) {
	runtimeDir := t.TempDir()
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := protocolPaths(runtimeDir)
	if err := writeMarker(paths.pending, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(runtimeDir, "target")
	if err := writeMarker(target, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, paths.request); err != nil {
		t.Fatal(err)
	}
	if _, err := validateHelperRequest(runtimeDir, paths); err == nil {
		t.Fatal("symlink request marker was accepted")
	}
}
