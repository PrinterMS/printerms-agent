package windowsinstaller

import (
	"os"
	"strings"
	"testing"
)

func TestFreshSetupWritesTheDeviceTokenProtected(t *testing.T) {
	raw, err := os.ReadFile("install_commit_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	marker := strings.Index(source, "commit approved device token")
	if marker < 0 {
		t.Fatal("commitFiles no longer reports a failed fresh-enrolment token write; update this guard")
	}
	start := strings.LastIndex(source[:marker], "if !preserveState {")
	if start < 0 {
		t.Fatal("the fresh-enrolment token write is no longer inside an if !preserveState branch; update this guard")
	}
	branch := source[start : marker+len("commit approved device token")]
	if !strings.Contains(branch, "config.WriteProtectedTokenFile(") {
		t.Fatalf("a fresh Setup enrolment must write the device token with config.WriteProtectedTokenFile:\n%s", branch)
	}
	if strings.Contains(branch, "atomicfile.WritePrivate(") {
		t.Fatalf("a fresh Setup enrolment still writes the device token as plaintext:\n%s", branch)
	}
}

func TestSetupUpgradeKeepsTheExistingTokenFile(t *testing.T) {
	raw, err := os.ReadFile("install_commit_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), "WriteProtectedTokenFile(") != 1 {
		t.Fatal("WriteProtectedTokenFile must be used exactly once in install_commit_windows.go, in the fresh-enrolment branch only")
	}
}
