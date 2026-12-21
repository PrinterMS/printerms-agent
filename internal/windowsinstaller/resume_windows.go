//go:build windows

package windowsinstaller

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
	"github.com/PrinterMS/printerms-agent/internal/winfs"
)

const (
	activationResumeFile        = "resume.json"
	activationAuthorizationFile = "authorization.json"
	deviceTokenFile             = "device_token"
	stagedSetupFile             = "PrinterMS-Agent-Setup.staged.exe"
	maximumResumeFileBytes      = 8 << 10
	// ADR-0124
	maximumDeviceTokenBytes = 4 << 10
	maximumResumeCandidates = 4096
)

type activationWorkspace struct {
	Root              string
	StateDir          string
	StagedAgent       string
	StagedSetup       string
	ResumePath        string
	AuthorizationPath string
	CreatedAt         time.Time
}

type fileAuthorizationStore struct {
	path      string
	tokenPath string
}

func (store fileAuthorizationStore) ProtectApprovedToken() error {
	if strings.TrimSpace(store.tokenPath) == "" {
		return errors.New("approved token path is missing")
	}
	return applySDDL(store.tokenPath, windows.SE_FILE_OBJECT, systemAdministratorsFileSDDL)
}

func (store fileAuthorizationStore) SaveApprovedToken(token string) error {
	if strings.TrimSpace(store.tokenPath) == "" {
		return errors.New("approved token path is missing")
	}
	if err := validateDeviceToken(token); err != nil {
		return err
	}
	return writeAdministratorOnlyAtomic(store.tokenPath, []byte(strings.TrimSpace(token)+"\n"))
}

func (store fileAuthorizationStore) Load() (deviceauth.AuthorizationState, error) {
	if err := validateAdministratorOnlyFile(store.path); err != nil {
		return deviceauth.AuthorizationState{}, err
	}
	raw, err := atomicfile.ReadBounded(store.path, maximumResumeFileBytes)
	if err != nil {
		return deviceauth.AuthorizationState{}, err
	}
	var authorization deviceauth.AuthorizationState
	if err := json.Unmarshal(raw, &authorization); err != nil {
		return deviceauth.AuthorizationState{}, fmt.Errorf("decode preserved authorization: %w", err)
	}
	return authorization, nil
}

func (store fileAuthorizationStore) Save(authorization deviceauth.AuthorizationState) error {
	raw, err := json.Marshal(authorization)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeAdministratorOnlyAtomic(store.path, raw)
}

func (store fileAuthorizationStore) Clear() error {
	err := os.Remove(store.path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func prepareActivationWorkspace(ctx context.Context, paths Paths, release ReleaseInfo, ticket string, payload []byte, logger *slog.Logger) (activationWorkspace, bool, error) {
	setupPath, err := os.Executable()
	if err != nil {
		return activationWorkspace{}, false, fmt.Errorf("resolve running setup: %w", err)
	}
	setupBytes, err := os.ReadFile(setupPath) //nolint:gosec // the running setup is immediately staged below
	if err != nil {
		return activationWorkspace{}, false, fmt.Errorf("read running setup: %w", err)
	}
	if err := createProtectedDirectory(paths.Transactions, systemAdministratorsDirectorySDDL); err != nil {
		return activationWorkspace{}, false, err
	}
	resumed, found, err := findActivationWorkspace(ctx, paths.Transactions, release, ticket, logger)
	if err != nil {
		return activationWorkspace{}, false, err
	}
	if found {
		if err := writeAdministratorOnlyAtomic(resumed.StagedAgent, payload); err != nil {
			return activationWorkspace{}, false, fmt.Errorf("refresh staged agent: %w", err)
		}
		if err := writeAdministratorOnlyAtomic(resumed.StagedSetup, setupBytes); err != nil {
			return activationWorkspace{}, false, fmt.Errorf("refresh staged setup: %w", err)
		}
		return resumed, true, nil
	}

	nonce, err := winfs.RandomNonce(16)
	if err != nil {
		return activationWorkspace{}, false, err
	}
	workspace := activationWorkspaceForRoot(filepath.Join(paths.Transactions, nonce))
	workspace.CreatedAt = time.Now().UTC()
	if err := createProtectedDirectory(workspace.StateDir, systemAdministratorsDirectorySDDL); err != nil {
		return activationWorkspace{}, false, err
	}
	record := newActivationResumeRecord(ticket, release, workspace.CreatedAt)
	encoded, err := json.Marshal(record)
	if err != nil {
		return activationWorkspace{}, false, err
	}
	if err := writeAdministratorOnlyAtomic(workspace.ResumePath, append(encoded, '\n')); err != nil {
		return activationWorkspace{}, false, err
	}
	if err := writeAdministratorOnlyAtomic(workspace.StagedAgent, payload); err != nil {
		return activationWorkspace{}, false, err
	}
	if err := writeAdministratorOnlyAtomic(workspace.StagedSetup, setupBytes); err != nil {
		return activationWorkspace{}, false, err
	}
	return workspace, false, nil
}

func findActivationWorkspace(ctx context.Context, root string, release ReleaseInfo, ticket string, logger *slog.Logger) (activationWorkspace, bool, error) {
	candidates, err := scanInstallerTransactionRoots(root)
	if err != nil {
		return activationWorkspace{}, false, err
	}
	var matches []activationWorkspace
	for _, candidate := range candidates {
		if candidate.HasJournal {
			return activationWorkspace{}, false, errors.New("pending installer transaction must be recovered before activation can resume")
		}
		candidateRoot := candidate.Root
		workspace := activationWorkspaceForRoot(candidateRoot)
		if err := validateActivationWorkspaceDirectories(candidateRoot); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return activationWorkspace{}, false, err
		}
		_, approved, tokenErr := workspace.loadApprovedToken()
		if tokenErr != nil {
			return activationWorkspace{}, false, fmt.Errorf("inspect preserved activation identity: %w", tokenErr)
		}
		record, recordErr := loadActivationResumeRecord(candidateRoot)
		if recordErr != nil {
			if approved {
				return activationWorkspace{}, false, fmt.Errorf("approved activation workspace has no valid identity provenance: %w", recordErr)
			}
			continue
		}
		if record.matches(ticket, release) {
			matchedWorkspace, match := readActivationWorkspace(candidateRoot, release, ticket)
			if match {
				matches = append(matches, matchedWorkspace)
			} else if approved {
				return activationWorkspace{}, false, errors.New("approved matching activation workspace is unsafe")
			}
			continue
		}
		if approved {
			source := newIdentitySource(workspace.StateDir, candidateRoot, record.identityProvenance())
			if _, err := revokeIdentitySources(ctx, logger, []identitySource{source}, "", true); err != nil {
				return activationWorkspace{}, false, fmt.Errorf("revoke abandoned approved activation: %w", err)
			}
		}
		if err := safeRemoveTree(candidateRoot); err != nil {
			return activationWorkspace{}, false, fmt.Errorf("remove abandoned activation workspace: %w", err)
		}
	}
	if len(matches) == 0 {
		return activationWorkspace{}, false, nil
	}
	sort.Slice(matches, func(left, right int) bool { return matches[left].CreatedAt.After(matches[right].CreatedAt) })
	primary, err := consolidateMatchingActivationWorkspaces(matches)
	if err != nil {
		return activationWorkspace{}, false, err
	}
	return primary, true, nil
}

func consolidateMatchingActivationWorkspaces(matches []activationWorkspace) (activationWorkspace, error) {
	primaryIndex := 0
	var primaryToken []byte
	for index, workspace := range matches {
		token, approved, err := workspace.loadApprovedToken()
		if err != nil {
			return activationWorkspace{}, err
		}
		if approved {
			primaryIndex = index
			primaryToken = token
			break
		}
	}
	primary := matches[primaryIndex]
	for index, workspace := range matches {
		if index == primaryIndex {
			continue
		}
		token, approved, err := workspace.loadApprovedToken()
		if err != nil {
			return activationWorkspace{}, err
		}
		if approved && (len(primaryToken) == 0 || !constantTimeStringEqual(string(token), string(primaryToken))) {
			return activationWorkspace{}, errors.New("matching activation workspaces contain conflicting approved identities")
		}
		if err := safeRemoveTree(workspace.Root); err != nil {
			return activationWorkspace{}, fmt.Errorf("remove duplicate matching activation workspace: %w", err)
		}
	}
	return primary, nil
}

func loadActivationResumeRecord(root string) (activationResumeRecord, error) {
	resumePath := filepath.Join(root, activationResumeFile)
	if err := validateAdministratorOnlyFile(resumePath); err != nil {
		return activationResumeRecord{}, err
	}
	raw, err := atomicfile.ReadBounded(resumePath, maximumResumeFileBytes)
	if err != nil {
		return activationResumeRecord{}, err
	}
	var record activationResumeRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return activationResumeRecord{}, err
	}
	if record.Schema != activationResumeSchema || record.CreatedAt.IsZero() {
		return activationResumeRecord{}, errors.New("activation resume record identity is invalid")
	}
	if err := record.identityProvenance().validate(); err != nil {
		return activationResumeRecord{}, err
	}
	return record, nil
}

func readActivationWorkspace(root string, release ReleaseInfo, ticket string) (activationWorkspace, bool) {
	info, err := os.Lstat(root)
	if err != nil || !isDirectDirectory(info, root) {
		return activationWorkspace{}, false
	}
	record, err := loadActivationResumeRecord(root)
	if err != nil || !record.matches(ticket, release) {
		return activationWorkspace{}, false
	}
	workspace := activationWorkspaceForRoot(root)
	workspace.CreatedAt = record.CreatedAt
	if err := validateActivationWorkspaceDirectories(root); err != nil {
		return activationWorkspace{}, false
	}
	return workspace, true
}

func validateActivationWorkspaceDirectories(root string) error {
	for _, path := range []string{root, filepath.Join(root, "activation"), filepath.Join(root, "activation", "state")} {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !isDirectDirectory(info, path) {
			return fmt.Errorf("unsafe activation workspace directory: %s", path)
		}
	}
	return nil
}

func activationWorkspaceForRoot(root string) activationWorkspace {
	return activationWorkspace{
		Root:              root,
		StateDir:          filepath.Join(root, "activation", "state"),
		StagedAgent:       filepath.Join(root, AgentExecutableName),
		StagedSetup:       filepath.Join(root, stagedSetupFile),
		ResumePath:        filepath.Join(root, activationResumeFile),
		AuthorizationPath: filepath.Join(root, activationAuthorizationFile),
	}
}

func validTransactionName(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 16
}

func (workspace activationWorkspace) tokenPath() string {
	return filepath.Join(workspace.StateDir, deviceTokenFile)
}

func (workspace activationWorkspace) loadApprovedToken() ([]byte, bool, error) {
	path := workspace.tokenPath()
	if err := validateAdministratorOnlyFile(path); err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	raw, err := atomicfile.ReadBounded(path, maximumDeviceTokenBytes)
	if err != nil {
		return nil, false, err
	}
	token, err := parseDeviceTokenMarker(raw)
	if err != nil {
		return nil, false, err
	}
	return []byte(token), true, nil
}

func (workspace activationWorkspace) hasRecoverableState() bool {
	if _, present, err := workspace.loadApprovedToken(); err == nil && present {
		return true
	}
	_, err := (fileAuthorizationStore{path: workspace.AuthorizationPath}).Load()
	return err == nil
}

func validateAdministratorOnlyFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !isDirectRegularFile(info, path) {
		return errors.New("protected installer state is not a regular file")
	}
	descriptor, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("read protected installer state ACL: %w", err)
	}
	return validateAdministratorOnlyFileDescriptor(descriptor, true)
}

func validateAdministratorOnlyFileDescriptor(descriptor *windows.SECURITY_DESCRIPTOR, requireTrustedOwner bool) error {
	return validateAdministratorOnlyDescriptor(descriptor, requireTrustedOwner, 0)
}

func validateAdministratorOnlyDirectoryDescriptor(
	descriptor *windows.SECURITY_DESCRIPTOR,
	requireTrustedOwner bool,
	allowAnchorFlags bool,
) error {
	directoryFlags := uint8(windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE)
	if allowAnchorFlags {
		return validateAdministratorOnlyDescriptor(descriptor, requireTrustedOwner, 0, directoryFlags)
	}
	return validateAdministratorOnlyDescriptor(descriptor, requireTrustedOwner, directoryFlags)
}

func validateAdministratorOnlyDescriptor(
	descriptor *windows.SECURITY_DESCRIPTOR,
	requireTrustedOwner bool,
	allowedACEFlags ...uint8,
) error {
	if descriptor == nil {
		return errors.New("protected installer state has no security descriptor")
	}
	if len(allowedACEFlags) == 0 {
		return errors.New("protected installer state has no allowed ACE shape")
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("protected installer state inherits permissions")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("protected installer state has no DACL")
	}
	if dacl.AceCount != 2 {
		return fmt.Errorf("protected installer state has %d ACEs; expected exactly 2", dacl.AceCount)
	}
	allowed, err := administratorOnlySIDs()
	if err != nil {
		return err
	}
	if requireTrustedOwner {
		if err := validateAdministratorOnlyOwnerWithAllowedSIDs(descriptor, allowed); err != nil {
			return err
		}
	}
	found := make(map[string]bool, len(allowed))
	var descriptorACEFlags uint8
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("protected installer state has an unexpected ACE")
		}
		if !slices.Contains(allowedACEFlags, ace.Header.AceFlags) {
			return fmt.Errorf("protected installer state ACE %d has unexpected flags %#x", index, ace.Header.AceFlags)
		}
		if index == 0 {
			descriptorACEFlags = ace.Header.AceFlags
		} else if ace.Header.AceFlags != descriptorACEFlags {
			return errors.New("protected installer state mixes file and directory ACE flags")
		}
		if ace.Mask != administratorOnlyFileFullAccess {
			return fmt.Errorf("protected installer state ACE %d does not grant exact full control", index)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if _, ok := allowed[sid]; !ok {
			return fmt.Errorf("protected installer state grants access to unexpected SID %s", sid)
		}
		if found[sid] {
			return fmt.Errorf("protected installer state repeats SID %s", sid)
		}
		found[sid] = true
	}
	for sid := range allowed {
		if !found[sid] {
			return fmt.Errorf("protected installer state is missing SID %s", sid)
		}
	}
	return nil
}

func validateAdministratorOnlyOwner(descriptor *windows.SECURITY_DESCRIPTOR) error {
	allowed, err := administratorOnlySIDs()
	if err != nil {
		return err
	}
	return validateAdministratorOnlyOwnerWithAllowedSIDs(descriptor, allowed)
}

func administratorOnlySIDs() (map[string]struct{}, error) {
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	administratorsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	return map[string]struct{}{systemSID.String(): {}, administratorsSID.String(): {}}, nil
}

func validateAdministratorOnlyOwnerWithAllowedSIDs(descriptor *windows.SECURITY_DESCRIPTOR, allowed map[string]struct{}) error {
	if descriptor == nil {
		return errors.New("protected installer state has no security descriptor")
	}
	owner, _, ownerErr := descriptor.Owner()
	if ownerErr != nil || owner == nil {
		return errors.New("protected installer state has no trusted owner")
	}
	if _, trusted := allowed[owner.String()]; !trusted {
		return fmt.Errorf("protected installer state owner %s is not SYSTEM or Administrators", owner.String())
	}
	return nil
}

const administratorOnlyFileFullAccess = windows.ACCESS_MASK(0x001f01ff)
