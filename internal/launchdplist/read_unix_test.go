//go:build linux || darwin

package launchdplist

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func owner() uint32 { return uint32(os.Geteuid()) }

func trustedDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writePlist(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(trustedDir(t), "job.plist")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadTrustedReadsAPlistOfTheTrustedOwner(t *testing.T) {
	job, err := ReadTrusted(writePlist(t, collectorPlist, 0o644), owner())
	if err != nil {
		t.Fatalf("ReadTrusted: %v", err)
	}
	if job.UserName != "_printerms" {
		t.Fatalf("UserName = %q", job.UserName)
	}
}

func TestReadTrustedRefusesWhatAnotherAccountCouldHaveWritten(t *testing.T) {
	cases := map[string]func(t *testing.T) (string, uint32){
		"other owner": func(t *testing.T) (string, uint32) {
			return writePlist(t, collectorPlist, 0o644), owner() + 1
		},
		"group-writable": func(t *testing.T) (string, uint32) {
			return writePlist(t, collectorPlist, 0o664), owner()
		},
		"world-writable": func(t *testing.T) (string, uint32) {
			return writePlist(t, collectorPlist, 0o646), owner()
		},
		"symlink": func(t *testing.T) (string, uint32) {
			link := filepath.Join(trustedDir(t), "job.plist")
			if err := os.Symlink(writePlist(t, collectorPlist, 0o644), link); err != nil {
				t.Fatal(err)
			}
			return link, owner()
		},
		"directory": func(t *testing.T) (string, uint32) {
			path := filepath.Join(trustedDir(t), "job.plist")
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
			return path, owner()
		},
		"oversized": func(t *testing.T) (string, uint32) {
			return writePlist(t, collectorPlist+strings.Repeat("<!-- -->", MaxBytes/8), 0o644), owner()
		},
		"writable directory": func(t *testing.T) (string, uint32) {
			path := writePlist(t, collectorPlist, 0o644)
			if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
				t.Fatal(err)
			}
			return path, owner()
		},
		"missing": func(t *testing.T) (string, uint32) {
			return filepath.Join(trustedDir(t), "job.plist"), owner()
		},
		"malformed": func(t *testing.T) (string, uint32) {
			return writePlist(t, "<plist><dict>", 0o644), owner()
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			path, trusted := setup(t)
			if job, err := ReadTrusted(path, trusted); err == nil {
				t.Fatalf("%s: accepted as %+v", name, job)
			}
		})
	}
}

func TestLookupUIDResolvesTheCurrentAccount(t *testing.T) {
	current, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		t.Fatalf("the test account is not resolvable: %v", err)
	}
	uid, err := LookupUID(current.Username)
	if err != nil {
		t.Fatalf("LookupUID(%q): %v", current.Username, err)
	}
	if strconv.FormatUint(uint64(uid), 10) != current.Uid {
		t.Fatalf("LookupUID(%q) = %d, want %s", current.Username, uid, current.Uid)
	}
	if _, err := LookupUID("printerms-no-such-account-7f3a"); err == nil {
		t.Fatal("an unknown account resolved")
	}
}
