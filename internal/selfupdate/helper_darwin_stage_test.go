//go:build darwin

package selfupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

func candidateFixture(t *testing.T, body string, mode os.FileMode) (string, agentupdate.Artifact) {
	t.Helper()
	path := filepath.Join(privateDir(t, 0o700), "candidate")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	return path, agentupdate.Artifact{Platform: "darwin_arm64", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))}
}

func TestStageDarwinCandidateCopiesTheVerifiedBytesIntoTheHelperDirectory(t *testing.T) {
	candidate, artifact := candidateFixture(t, "signed agent bytes", 0o600)
	directory := privateDir(t, 0o700)
	staged, err := stageCandidateIn(directory, currentUID(), candidate, []uint32{0, currentUID()}, artifact)
	if err != nil {
		t.Fatalf("stageCandidateIn: %v", err)
	}
	if filepath.Dir(staged) != directory {
		t.Fatalf("staged copy %s is outside the helper directory %s", staged, directory)
	}
	raw, err := os.ReadFile(staged)
	if err != nil || string(raw) != "signed agent bytes" {
		t.Fatalf("staged copy = %q, %v", raw, err)
	}
	info, err := os.Lstat(staged)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("staged copy mode = %v, %v; want 0700", info.Mode(), err)
	}
	if err := os.WriteFile(candidate, []byte("swapped bytes!!!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := agentupdate.VerifyCandidateFile(staged, artifact); err != nil {
		t.Fatalf("the staged copy no longer verifies after the collector file changed: %v", err)
	}
}

func TestStageDarwinCandidateRefusesBytesThatDoNotMatchTheSignedArtifact(t *testing.T) {
	candidate, artifact := candidateFixture(t, "signed agent bytes", 0o600)
	if err := os.WriteFile(candidate, []byte("tampered agent bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	directory := privateDir(t, 0o700)
	if _, err := stageCandidateIn(directory, currentUID(), candidate, []uint32{currentUID()}, artifact); err == nil {
		t.Fatal("a candidate that does not match the signed artifact was staged")
	}
	if _, err := os.Lstat(filepath.Join(directory, stagedCandidateName)); !os.IsNotExist(err) {
		t.Fatalf("a rejected copy was left in the helper directory: %v", err)
	}
}

func TestStageDarwinCandidateRefusesUntrustedSources(t *testing.T) {
	directory := privateDir(t, 0o700)
	t.Run("owner outside the set", func(t *testing.T) {
		candidate, artifact := candidateFixture(t, "signed agent bytes", 0o600)
		if _, err := stageCandidateIn(directory, currentUID(), candidate, []uint32{0, elsewhereUID()}, artifact); err == nil {
			t.Fatal("a candidate owned by neither root nor the collector was staged")
		}
	})
	t.Run("wider mode", func(t *testing.T) {
		candidate, artifact := candidateFixture(t, "signed agent bytes", 0o644)
		if _, err := stageCandidateIn(directory, currentUID(), candidate, []uint32{currentUID()}, artifact); err == nil {
			t.Fatal("a 0644 candidate was staged")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		candidate, artifact := candidateFixture(t, "signed agent bytes", 0o600)
		link := filepath.Join(t.TempDir(), "candidate")
		if err := os.Symlink(candidate, link); err != nil {
			t.Fatal(err)
		}
		if _, err := stageCandidateIn(directory, currentUID(), link, []uint32{currentUID()}, artifact); err == nil {
			t.Fatal("a symlinked candidate was staged")
		}
	})
	t.Run("helper directory not private", func(t *testing.T) {
		candidate, artifact := candidateFixture(t, "signed agent bytes", 0o600)
		if _, err := stageCandidateIn(privateDir(t, 0o755), currentUID(), candidate, []uint32{currentUID()}, artifact); err == nil {
			t.Fatal("a candidate was staged into a directory others can read")
		}
	})
	t.Run("helper directory of another owner", func(t *testing.T) {
		candidate, artifact := candidateFixture(t, "signed agent bytes", 0o600)
		if _, err := stageCandidateIn(directory, elsewhereUID(), candidate, []uint32{currentUID()}, artifact); err == nil {
			t.Fatal("a candidate was staged into a directory not owned by the helper")
		}
	})
}

func TestReadTrustedUpdateFileChecksTheOpenedFile(t *testing.T) {
	dir := privateDir(t, 0o700)
	path := filepath.Join(dir, "agent-update-manifest.json")
	if err := os.WriteFile(path, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := readTrustedUpdateFile(path, []uint32{0, currentUID()}, 0o600, 64)
	if err != nil || string(raw) != `{"v":1}` {
		t.Fatalf("readTrustedUpdateFile = %q, %v", raw, err)
	}
	if _, err := readTrustedUpdateFile(path, []uint32{0, currentUID()}, 0o600, 3); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("an oversized file was read: %v", err)
	}
	if _, err := readTrustedUpdateFile(path, []uint32{0, elsewhereUID()}, 0o600, 64); err == nil {
		t.Fatal("a file of an untrusted owner was read")
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readTrustedUpdateFile(link, []uint32{currentUID()}, 0o600, 64); err == nil {
		t.Fatal("a symlink was followed")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readTrustedUpdateFile(fifo, []uint32{currentUID()}, 0o600, 64); err == nil {
		t.Fatal("a FIFO was read as an update file")
	}
}
