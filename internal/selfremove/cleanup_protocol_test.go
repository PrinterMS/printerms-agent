package selfremove

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
)

func TestCleanupRequestRoundTripPreservesValidatedPlan(t *testing.T) {
	request := buildCleanupRequest(t)

	encoded, err := encodeCleanupRequest(request)
	if err != nil {
		t.Fatalf("encodeCleanupRequest: %v", err)
	}
	decoded, err := decodeCleanupRequest(encoded)
	if err != nil {
		t.Fatalf("decodeCleanupRequest: %v", err)
	}

	if decoded.ParentPID != request.ParentPID || decoded.Plan != request.Plan || decoded.Nonce != request.Nonce {
		t.Fatalf("decoded request = %+v, want %+v", decoded, request)
	}
}

func TestDecodeCleanupRequestRejectsUnknownFields(t *testing.T) {
	payload := `{"parentPid":1,"unexpected":true}`
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))

	_, err := decodeCleanupRequest(encoded)

	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("decode error = %v, want unknown-field rejection", err)
	}
}

func TestValidateCleanupRequestRejectsWorkspaceOverlappingRemovalTarget(t *testing.T) {
	request := buildCleanupRequest(t)
	request.Workspace = filepath.Join(request.Plan.DataDir, "cleanup")
	request.ReadyPath = filepath.Join(request.Workspace, "ready")
	request.CommitPath = filepath.Join(request.Workspace, "commit")
	request.LogPath = filepath.Join(request.Workspace, "cleanup.log")

	_, err := validateCleanupRequest(request)

	if err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("validation error = %v, want overlap rejection", err)
	}
}

func TestValidateCleanupRequestRejectsDataDirectoryContainingInstall(t *testing.T) {
	request := buildCleanupRequest(t)
	request.Plan.DataDir = filepath.Dir(request.InstallDir)

	_, err := validateCleanupRequest(request)

	if err == nil || !strings.Contains(err.Error(), "must not contain") {
		t.Fatalf("validation error = %v, want containing-data-dir rejection", err)
	}
}

func TestValidateCleanupRequestRejectsReusedHandshakeMarker(t *testing.T) {
	request := buildCleanupRequest(t)
	request.CommitPath = request.ReadyPath

	_, err := validateCleanupRequest(request)

	if err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("validation error = %v, want distinct-marker rejection", err)
	}
}

func TestPathContainsHonorsDirectoryBoundary(t *testing.T) {
	base := filepath.Join(t.TempDir(), "agent")

	if !pathContains(base, filepath.Join(base, "state", "token")) {
		t.Fatal("expected descendant path to be contained")
	}
	if pathContains(base, base+"-backup") {
		t.Fatal("sibling with matching prefix must not be treated as contained")
	}
}

func buildCleanupRequest(t *testing.T) cleanupRequest {
	t.Helper()
	base := t.TempDir()
	installDir := filepath.Join(base, "install")
	workspace := filepath.Join(base, "workspace")
	return cleanupRequest{
		ParentPID: 42,
		Plan: Plan{
			BinaryPath: filepath.Join(installDir, "printerms-agent"),
			ConfigPath: filepath.Join(installDir, "agent.json"),
			DataDir:    filepath.Join(base, "state"),
		},
		InstallDir: installDir,
		Workspace:  workspace,
		ReadyPath:  filepath.Join(workspace, "ready"),
		CommitPath: filepath.Join(workspace, "commit"),
		LogPath:    filepath.Join(workspace, "cleanup.log"),
		Nonce:      strings.Repeat("a", 64),
	}
}
