//go:build linux || darwin

package selfremove

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func privateRuntimeDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestProtocolPathsUseTheFixedMarkerNames(t *testing.T) {
	dir := privateRuntimeDir(t)
	paths := protocolPaths(dir)
	want := markerPaths{
		request:  filepath.Join(dir, "decommission.request"),
		pending:  filepath.Join(dir, "decommission.commit.pending"),
		commit:   filepath.Join(dir, "decommission.commit"),
		accepted: filepath.Join(dir, "decommission.accepted"),
	}
	if paths != want {
		t.Fatalf("protocolPaths = %+v, want %+v", paths, want)
	}
}

func TestWriteMarkerCreatesExclusivelyWithTheGivenMode(t *testing.T) {
	path := filepath.Join(privateRuntimeDir(t), "marker")
	if err := writeMarker(path, 0o400); err != nil {
		t.Fatalf("writeMarker: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 || info.Size() != 0 {
		t.Fatalf("marker = mode %v size %d, want an empty regular 0400 file", info.Mode(), info.Size())
	}
	if err := writeMarker(path, 0o400); err == nil {
		t.Fatal("writeMarker replaced an existing marker")
	}
}

func TestTrustedMarkerChecksTypeModeAndOwner(t *testing.T) {
	dir := privateRuntimeDir(t)
	uid := uint32(os.Geteuid())
	path := filepath.Join(dir, "accepted")
	if err := writeMarker(path, 0o400); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !trustedMarker(info, uid, 0o400) {
		t.Fatal("owner-written 0400 marker was not trusted")
	}
	if trustedMarker(info, uid, 0o600) {
		t.Fatal("marker with a different mode was trusted")
	}
	if trustedMarker(info, uid+1, 0o400) {
		t.Fatal("marker owned by another user was trusted")
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if trustedMarker(dirInfo, uid, 0o700) {
		t.Fatal("a directory was trusted as a marker")
	}
}

func TestValidateHelperRequestAcceptsOnlyAPrivateFreshRequest(t *testing.T) {
	stage := func(t *testing.T) (string, markerPaths) {
		t.Helper()
		dir := privateRuntimeDir(t)
		paths := protocolPaths(dir)
		for _, path := range []string{paths.request, paths.pending} {
			if err := writeMarker(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir, paths
	}

	dir, paths := stage(t)
	uid, err := validateHelperRequest(dir, paths)
	if err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	if uid != uint32(os.Geteuid()) {
		t.Fatalf("owner uid = %d, want the runtime directory owner %d", uid, os.Geteuid())
	}

	for name, mutate := range map[string]func(t *testing.T, dir string, paths markerPaths){
		"group-accessible directory": func(t *testing.T, dir string, _ markerPaths) {
			if err := os.Chmod(dir, 0o750); err != nil {
				t.Fatal(err)
			}
		},
		"missing pending marker": func(t *testing.T, _ string, paths markerPaths) {
			if err := os.Remove(paths.pending); err != nil {
				t.Fatal(err)
			}
		},
		"request marker with a wider mode": func(t *testing.T, _ string, paths markerPaths) {
			if err := os.Chmod(paths.request, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"commit marker already present": func(t *testing.T, _ string, paths markerPaths) {
			if err := writeMarker(paths.commit, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"acceptance marker already present": func(t *testing.T, _ string, paths markerPaths) {
			if err := writeMarker(paths.accepted, 0o400); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, paths := stage(t)
			mutate(t, dir, paths)
			if _, err := validateHelperRequest(dir, paths); err == nil {
				t.Fatal("request was accepted")
			}
		})
	}
}

func TestWaitForCommitValidatesTheCommitMarker(t *testing.T) {
	uid := uint32(os.Geteuid())
	t.Run("owner commit", func(t *testing.T) {
		path := filepath.Join(privateRuntimeDir(t), "decommission.commit")
		if err := writeMarker(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := waitForCommit(path, uid, time.Second); err != nil {
			t.Fatalf("waitForCommit: %v", err)
		}
	})
	t.Run("commit from another owner", func(t *testing.T) {
		path := filepath.Join(privateRuntimeDir(t), "decommission.commit")
		if err := writeMarker(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := waitForCommit(path, uid+1, time.Second); err == nil {
			t.Fatal("commit owned by another user was accepted")
		}
	})
	t.Run("no commit before the deadline", func(t *testing.T) {
		path := filepath.Join(privateRuntimeDir(t), "decommission.commit")
		err := waitForCommit(path, uid, 20*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "not committed") {
			t.Fatalf("waitForCommit without a commit = %v, want a timeout", err)
		}
	})
}

func TestRemoveIfPresentIgnoresOnlyAMissingPath(t *testing.T) {
	dir := privateRuntimeDir(t)
	if err := removeIfPresent(filepath.Join(dir, "missing")); err != nil {
		t.Fatalf("missing path: %v", err)
	}
	file := filepath.Join(dir, "file")
	if err := writeMarker(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeIfPresent(file); err != nil {
		t.Fatalf("existing file: %v", err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatalf("file survived removal: %v", err)
	}
	nonEmpty := filepath.Join(dir, "dir")
	if err := os.Mkdir(nonEmpty, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeMarker(filepath.Join(nonEmpty, "child"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeIfPresent(nonEmpty); err == nil {
		t.Fatal("a non-empty directory was reported as removed")
	}
}
