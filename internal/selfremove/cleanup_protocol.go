package selfremove

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

const maxEncodedCleanupRequest = 24 * 1024

type cleanupRequest struct {
	ParentPID  int    `json:"parentPid"`
	Plan       Plan   `json:"plan"`
	InstallDir string `json:"installDir"`
	Workspace  string `json:"workspace"`
	ReadyPath  string `json:"readyPath"`
	CommitPath string `json:"commitPath"`
	LogPath    string `json:"logPath"`
	Nonce      string `json:"nonce"`
}

func encodeCleanupRequest(request cleanupRequest) (string, error) {
	payload, err := json.Marshal(request)
	if err != nil {
		return "", fmt.Errorf("encode cleanup request: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	if len(encoded) > maxEncodedCleanupRequest {
		return "", fmt.Errorf("cleanup request exceeds %d-byte limit", maxEncodedCleanupRequest)
	}
	return encoded, nil
}

func decodeCleanupRequest(encoded string) (cleanupRequest, error) {
	if encoded == "" || len(encoded) > maxEncodedCleanupRequest {
		return cleanupRequest{}, fmt.Errorf("invalid cleanup request length")
	}
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return cleanupRequest{}, fmt.Errorf("decode cleanup request: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request cleanupRequest
	if err := decoder.Decode(&request); err != nil {
		return cleanupRequest{}, fmt.Errorf("parse cleanup request: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return cleanupRequest{}, err
	}
	return validateCleanupRequest(request)
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("cleanup request contains trailing JSON")
		}
		return fmt.Errorf("parse cleanup request trailer: %w", err)
	}
	return nil
}

func validateCleanupRequest(request cleanupRequest) (cleanupRequest, error) {
	if request.ParentPID <= 0 {
		return cleanupRequest{}, fmt.Errorf("cleanup parent PID must be positive")
	}
	if len(request.Nonce) != 64 {
		return cleanupRequest{}, fmt.Errorf("cleanup nonce has invalid length")
	}
	if _, err := hex.DecodeString(request.Nonce); err != nil {
		return cleanupRequest{}, fmt.Errorf("cleanup nonce must be hexadecimal")
	}
	validatedPlan, err := validatePlan(request.Plan)
	if err != nil {
		return cleanupRequest{}, err
	}
	request.Plan = validatedPlan
	if request.InstallDir, err = validateRemovalPath("install directory", request.InstallDir, false); err != nil {
		return cleanupRequest{}, err
	}
	if !samePath(filepath.Dir(request.Plan.BinaryPath), request.InstallDir) {
		return cleanupRequest{}, fmt.Errorf("binary is not directly inside the install directory")
	}
	if request.Plan.DataDir != "" && pathContains(request.Plan.DataDir, request.InstallDir) {
		return cleanupRequest{}, fmt.Errorf("data directory must not contain the install directory")
	}
	return validateCleanupWorkspace(request)
}

func validateCleanupWorkspace(request cleanupRequest) (cleanupRequest, error) {
	var err error
	if request.Workspace, err = validateRemovalPath("cleanup workspace", request.Workspace, false); err != nil {
		return cleanupRequest{}, err
	}
	if pathsOverlap(request.Workspace, request.InstallDir) ||
		(request.Plan.DataDir != "" && pathsOverlap(request.Workspace, request.Plan.DataDir)) {
		return cleanupRequest{}, fmt.Errorf("cleanup workspace overlaps a removal target")
	}
	markers := []struct {
		label string
		path  *string
	}{
		{label: "ready marker", path: &request.ReadyPath},
		{label: "commit marker", path: &request.CommitPath},
		{label: "cleanup log", path: &request.LogPath},
	}
	for _, marker := range markers {
		validated, pathErr := validateRemovalPath(marker.label, *marker.path, false)
		if pathErr != nil {
			return cleanupRequest{}, pathErr
		}
		if !pathContains(request.Workspace, validated) || samePath(request.Workspace, validated) {
			return cleanupRequest{}, fmt.Errorf("%s must be inside the cleanup workspace", marker.label)
		}
		*marker.path = validated
	}
	if samePath(request.ReadyPath, request.CommitPath) ||
		samePath(request.ReadyPath, request.LogPath) ||
		samePath(request.CommitPath, request.LogPath) {
		return cleanupRequest{}, fmt.Errorf("cleanup marker and log paths must be distinct")
	}
	return request, nil
}

func pathsOverlap(first, second string) bool {
	return pathContains(first, second) || pathContains(second, first)
}

func pathContains(parent, child string) bool {
	relative, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(child))
	if err != nil || filepath.IsAbs(relative) {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}
