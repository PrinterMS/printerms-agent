//go:build darwin

package selfupdate

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func currentUID() uint32 { return uint32(os.Geteuid()) }

func elsewhereUID() uint32 { return currentUID() + 1 }

func privateDir(t *testing.T, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "Data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeFileMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestValidateDarwinUpdateDirectoryAcceptsRootOrTheCollectorOnly(t *testing.T) {
	dir := privateDir(t, 0o700)
	if err := validateDarwinUpdateDirectory(dir, []uint32{0, currentUID()}, 0o700); err != nil {
		t.Fatalf("collector-owned 0700 directory rejected: %v", err)
	}
	if err := validateDarwinUpdateDirectory(dir, []uint32{currentUID()}, 0o700); err != nil {
		t.Fatalf("collector-only owner set rejected the collector directory: %v", err)
	}
	if err := validateDarwinUpdateDirectory(dir, []uint32{0, elsewhereUID()}, 0o700); err == nil {
		t.Fatal("a directory owned by neither root nor the collector was accepted")
	}
	if err := validateDarwinUpdateDirectory(dir, nil, 0o700); err == nil {
		t.Fatal("an empty owner set accepted a directory")
	}
	if err := validateDarwinUpdateDirectory(privateDir(t, 0o750), []uint32{0, currentUID()}, 0o700); err == nil {
		t.Fatal("a group-accessible directory was accepted")
	}
	link := filepath.Join(t.TempDir(), "Data")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := validateDarwinUpdateDirectory(link, []uint32{0, currentUID()}, 0o700); err == nil {
		t.Fatal("a symlinked directory was accepted")
	}
	file := filepath.Join(t.TempDir(), "file")
	writeFileMode(t, file, 0o700)
	if err := validateDarwinUpdateDirectory(file, []uint32{0, currentUID()}, 0o700); err == nil {
		t.Fatal("a regular file was accepted as a directory")
	}
}

func TestTrustedUpdateFileAcceptsRootOrTheCollectorOnly(t *testing.T) {
	dir := privateDir(t, 0o700)
	path := filepath.Join(dir, "update.request")
	writeFileMode(t, path, 0o600)
	if !trustedUpdateFile(path, []uint32{0, currentUID()}, 0o600) {
		t.Fatal("a collector-owned 0600 file was not trusted")
	}
	if trustedUpdateFile(path, []uint32{0, elsewhereUID()}, 0o600) {
		t.Fatal("a file owned by neither root nor the collector was trusted")
	}
	if trustedUpdateFile(path, nil, 0o600) {
		t.Fatal("an empty owner set trusted a file")
	}
	if trustedUpdateFile(path, []uint32{0, currentUID()}, 0o400) {
		t.Fatal("a file with a different mode was trusted")
	}
	wide := filepath.Join(dir, "wide")
	writeFileMode(t, wide, 0o666)
	if trustedUpdateFile(wide, []uint32{0, currentUID()}, 0o600) {
		t.Fatal("a world-writable file was trusted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if trustedUpdateFile(link, []uint32{0, currentUID()}, 0o600) {
		t.Fatal("a symlink was trusted")
	}
	if trustedUpdateFile(dir, []uint32{0, currentUID()}, 0o700) {
		t.Fatal("a directory was trusted as a file")
	}
	if trustedUpdateFile(filepath.Join(dir, "missing"), []uint32{0, currentUID()}, 0o600) {
		t.Fatal("a missing file was trusted")
	}
}

func stageUpdateRequest(t *testing.T) (string, updateMarkers) {
	t.Helper()
	dir := privateDir(t, 0o700)
	paths := markerPaths(dir)
	writeFileMode(t, paths.request, 0o600)
	writeFileMode(t, paths.pending, 0o600)
	return dir, paths
}

func TestValidateDarwinUpdateRequestAcceptsACollectorOwnedRequest(t *testing.T) {
	dir, paths := stageUpdateRequest(t)
	if err := validateDarwinUpdateRequest(dir, paths, []uint32{0, currentUID()}); err != nil {
		t.Fatalf("collector-owned update request rejected: %v", err)
	}
}

func TestValidateDarwinUpdateRequestRejectsEveryOtherShape(t *testing.T) {
	t.Run("owner is neither root nor the collector", func(t *testing.T) {
		dir, paths := stageUpdateRequest(t)
		if err := validateDarwinUpdateRequest(dir, paths, []uint32{0, elsewhereUID()}); err == nil {
			t.Fatal("a request from an unrelated owner was accepted")
		}
	})
	for name, mutate := range map[string]func(t *testing.T, dir string, paths updateMarkers){
		"group-accessible directory": func(t *testing.T, dir string, _ updateMarkers) {
			if err := os.Chmod(dir, 0o750); err != nil {
				t.Fatal(err)
			}
		},
		"request with a wider mode": func(t *testing.T, _ string, paths updateMarkers) {
			if err := os.Chmod(paths.request, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"missing pending marker": func(t *testing.T, _ string, paths updateMarkers) {
			if err := os.Remove(paths.pending); err != nil {
				t.Fatal(err)
			}
		},
		"commit already present": func(t *testing.T, _ string, paths updateMarkers) {
			writeFileMode(t, paths.commit, 0o600)
		},
		"acceptance already present": func(t *testing.T, _ string, paths updateMarkers) {
			writeFileMode(t, paths.accepted, 0o400)
		},
		"request is a symlink": func(t *testing.T, dir string, paths updateMarkers) {
			target := filepath.Join(dir, "target")
			writeFileMode(t, target, 0o600)
			if err := os.Remove(paths.request); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, paths.request); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, paths := stageUpdateRequest(t)
			mutate(t, dir, paths)
			if err := validateDarwinUpdateRequest(dir, paths, []uint32{0, currentUID()}); err == nil {
				t.Fatalf("%s: request was accepted", name)
			}
		})
	}
}

const updateCollectorPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.printerms.agent</string>
  %s
  <key>ProgramArguments</key>
  <array><string>/usr/local/bin/printerms-agent</string><string>--config</string><string>/x/agent.json</string></array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
`

func writeUpdatePlist(t *testing.T, userLine string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "com.printerms.agent.plist")
	if err := os.WriteFile(path, []byte(strings.Replace(updateCollectorPlist, "%s", userLine, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDarwinCollectorUIDComesOnlyFromTheRootOwnedPlist(t *testing.T) {
	lookup := func(name string) (uint32, error) {
		switch name {
		case "_printerms":
			return 301, nil
		case "root":
			return 0, nil
		}
		return 0, errors.New("unknown user " + name)
	}
	user := "<key>UserName</key><string>_printerms</string>"

	uid, err := darwinCollectorUID(writeUpdatePlist(t, user, 0o644), currentUID(), lookup)
	if err != nil || uid != 301 {
		t.Fatalf("darwinCollectorUID = %d, %v; want 301, nil", uid, err)
	}

	for name, line := range map[string]string{"no UserName": "", "UserName root": "<key>UserName</key><string>root</string>"} {
		uid, err := darwinCollectorUID(writeUpdatePlist(t, line, 0o644), currentUID(), lookup)
		if err != nil || uid != 0 {
			t.Errorf("%s: darwinCollectorUID = %d, %v; want 0, nil (root collector)", name, uid, err)
		}
	}

	if _, err := darwinCollectorUID(writeUpdatePlist(t, user, 0o644), elsewhereUID(), lookup); err == nil {
		t.Error("a plist not owned by the trusted owner was used to pick the collector UID")
	}
	for name, mode := range map[string]os.FileMode{"group-writable": 0o664, "world-writable": 0o646} {
		if _, err := darwinCollectorUID(writeUpdatePlist(t, user, mode), currentUID(), lookup); err == nil {
			t.Errorf("a %s plist was used to pick the collector UID", name)
		}
	}
	unknown := "<key>UserName</key><string>nobody-such-user</string>"
	if _, err := darwinCollectorUID(writeUpdatePlist(t, unknown, 0o644), currentUID(), lookup); err == nil {
		t.Error("an unknown collector user was accepted")
	}
	if _, err := darwinCollectorUID(filepath.Join(t.TempDir(), "missing.plist"), currentUID(), lookup); err == nil {
		t.Error("a missing plist was accepted")
	}
}

func TestDarwinUpdateOwnersAlwaysIncludeRootAndTheCollectorOnce(t *testing.T) {
	if got := darwinUpdateOwners(301); !slices.Equal(got, []uint32{0, 301}) {
		t.Fatalf("darwinUpdateOwners(301) = %v, want [0 301]", got)
	}
	if got := darwinUpdateOwners(0); !slices.Equal(got, []uint32{0}) {
		t.Fatalf("darwinUpdateOwners(0) = %v, want [0]", got)
	}
}
