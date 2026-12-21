//go:build linux

package selfupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

func TestWriteRootJSONAppliesProtocolModeDespiteRestrictiveUmask(t *testing.T) {
	previousUmask := syscall.Umask(0o077)
	defer syscall.Umask(previousUmask)

	path := filepath.Join(t.TempDir(), "probation.json")
	if err := writeRootJSON(path, probationRecord{
		SchemaVersion: 1, Nonce: "0123456789abcdef0123456789abcdef",
		TargetVersion: "1.0.1", ManifestSequence: 1,
	}, 0o444); err != nil {
		t.Fatalf("writeRootJSON() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o444 {
		t.Fatalf("protocol mode = %o, want 444", info.Mode().Perm())
	}
}

func linuxTestCandidate(t *testing.T, content []byte) (string, string, agentupdate.Artifact) {
	t.Helper()
	candidates := filepath.Join(t.TempDir(), "agent-update-candidates")
	if err := os.Mkdir(candidates, 0o700); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(t.TempDir(), "printerms-agent-update")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	artifact := agentupdate.Artifact{Platform: "linux_amd64", SHA256: hex.EncodeToString(digest[:]), Size: int64(len(content))}
	candidate := agentupdate.CandidatePath(candidates, artifact.SHA256)
	if err := os.WriteFile(candidate, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return candidate, staging, artifact
}

func TestStageLinuxCandidateInstallsOnlyTheVerifiedStagedCopy(t *testing.T) {
	signed := []byte("#!/bin/sh\necho signed\n")
	candidate, staging, artifact := linuxTestCandidate(t, signed)
	uid := uint32(os.Getuid()) //nolint:gosec // test UID

	staged, err := stageCandidateIn(staging, uid, candidate, []uint32{uid}, artifact)
	if err != nil {
		t.Fatalf("stageCandidateIn() error = %v", err)
	}
	if filepath.Dir(staged) != staging {
		t.Fatalf("staged path %s is outside the private directory", staged)
	}
	if err := os.WriteFile(candidate, []byte("#!/bin/sh\necho tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := agentupdate.VerifyCandidateFile(staged, artifact); err != nil {
		t.Fatalf("staged copy changed with the collector file: %v", err)
	}
	installed := filepath.Join(t.TempDir(), "printerms-agent")
	if err := atomicCopy(staged, installed, 0o755); err != nil {
		t.Fatalf("atomicCopy() error = %v", err)
	}
	raw, err := os.ReadFile(installed) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(signed) {
		t.Fatalf("installed bytes = %q, want the signed candidate", raw)
	}
}

func TestStageLinuxCandidateRejectsMismatchAndSymlink(t *testing.T) {
	uid := uint32(os.Getuid()) //nolint:gosec // test UID

	candidate, staging, artifact := linuxTestCandidate(t, []byte("signed"))
	if err := os.WriteFile(candidate, []byte("swapped"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := stageCandidateIn(staging, uid, candidate, []uint32{uid}, artifact); err == nil {
		t.Fatal("candidate that does not match the signed digest was staged")
	}
	if _, err := os.Lstat(filepath.Join(staging, stagedCandidateName)); !os.IsNotExist(err) {
		t.Fatalf("rejected staged copy was left behind: %v", err)
	}

	candidate, staging, artifact = linuxTestCandidate(t, []byte("signed"))
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Rename(candidate, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, candidate); err != nil {
		t.Fatal(err)
	}
	if _, err := stageCandidateIn(staging, uid, candidate, []uint32{uid}, artifact); err == nil {
		t.Fatal("symlinked candidate was followed")
	}

	candidate, staging, artifact = linuxTestCandidate(t, []byte("signed"))
	if _, err := stageCandidateIn(staging, uid+1, candidate, []uint32{uid}, artifact); err == nil {
		t.Fatal("staging directory with the wrong owner was accepted")
	}
	if _, err := stageCandidateIn(staging, uid, candidate, []uint32{uid + 1}, artifact); err == nil {
		t.Fatal("candidate with the wrong owner was accepted")
	}
}
