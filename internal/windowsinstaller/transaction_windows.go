//go:build windows

package windowsinstaller

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const (
	commitJournalFile               = "commit-transaction.json"
	commitJournalSchema             = 5
	maximumCommitJournalBytes       = 1 << 20
	transactionPhasePrepared        = "prepared"
	transactionPhaseServicesStopped = "services_stopped"
	transactionPhaseFilesIntent     = "files_intent"
	transactionPhaseRegistryIntent  = "registry_intent"
	transactionPhaseRollback        = "rollback"
	transactionPhaseCommitted       = "committed"
	uninstallRegistryKeyPath        = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PrinterMS Agent`
)

var (
	uninstallStringValueNames = []string{
		"DisplayName", "DisplayVersion", "Publisher", "DisplayIcon", "InstallLocation",
		"UninstallString", "QuietUninstallString", "URLInfoAbout", "HelpLink", "InstallDate",
	}
	uninstallDWORDValueNames = []string{"NoModify", "NoRepair", "EstimatedSize"}
)

type namedSecuritySnapshot struct {
	SDDL      string `json:"sddl"`
	Protected bool   `json:"protected"`
}

type uninstallRegistrySnapshot struct {
	Exists  bool              `json:"exists"`
	Strings map[string]string `json:"strings,omitempty"`
	DWORDs  map[string]uint32 `json:"dwords,omitempty"`
}

type transactionJournal struct {
	Schema                 int                         `json:"schema"`
	Nonce                  string                      `json:"nonce"`
	Phase                  string                      `json:"phase"`
	HadInstallDir          bool                        `json:"had_install_dir"`
	HadDataDir             bool                        `json:"had_data_dir"`
	CreatedInstallDir      bool                        `json:"created_install_dir"`
	CreatedDataDir         bool                        `json:"created_data_dir"`
	InstallRollbackState   rollbackDirectoryState      `json:"install_rollback_state,omitempty"`
	DataRollbackState      rollbackDirectoryState      `json:"data_rollback_state,omitempty"`
	InstallDirSecurity     *namedSecuritySnapshot      `json:"install_dir_security,omitempty"`
	DataDirSecurity        *namedSecuritySnapshot      `json:"data_dir_security,omitempty"`
	PreservedTokenSecurity *namedSecuritySnapshot      `json:"preserved_token_security,omitempty"`
	ServiceSnapshots       map[string]*serviceSnapshot `json:"service_snapshots"`
	RegistrySnapshot       uninstallRegistrySnapshot   `json:"registry_snapshot"`
	RegistryMayBeChanged   bool                        `json:"registry_may_be_changed"`
	LegacyInstallDirs      []string                    `json:"legacy_install_dirs,omitempty"`
	LegacyDataDirs         []string                    `json:"legacy_data_dirs,omitempty"`
	PreviousIdentities     []identitySource            `json:"previous_identities,omitempty"`
	QuarantineOldState     bool                        `json:"quarantine_old_state"`
	PreserveIdentity       bool                        `json:"preserve_identity"`
	PreservedIdentityHash  string                      `json:"preserved_identity_sha256,omitempty"`
	ActivationTokenHash    string                      `json:"activation_token_sha256,omitempty"`
	Committed              bool                        `json:"committed"`
}

func (tx *transaction) captureFilesystemAndRegistryState(allowOrphanQuarantine bool) error {
	if !validTransactionName(tx.nonce) {
		return errors.New("invalid transaction nonce")
	}
	rollbackPaths := []string{
		tx.backupInstallDir,
		rollbackRestoringPath(tx.backupInstallDir),
		tx.backupDataDir,
		rollbackRestoringPath(tx.backupDataDir),
	}
	for _, rollbackPath := range rollbackPaths {
		if _, err := os.Lstat(rollbackPath); err == nil {
			return fmt.Errorf("unrecovered rollback path already exists: %s", rollbackPath)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	installSecurity, exists, err := captureDirectorySecurity(tx.paths.InstallDir)
	if err != nil {
		return fmt.Errorf("capture install directory security: %w", err)
	}
	tx.hadInstallDir = exists
	tx.installDirSecurity = installSecurity
	dataSecurity, exists, err := captureDirectorySecurity(tx.paths.DataDir)
	if err != nil {
		return fmt.Errorf("capture state directory security: %w", err)
	}
	tx.hadDataDir = exists
	tx.dataDirSecurity = dataSecurity
	registryState, err := captureUninstallRegistry()
	if err != nil {
		return fmt.Errorf("capture uninstall registry entry: %w", err)
	}
	tx.registrySnapshot = registryState
	legacyInstallDirs, legacyDataDirs, err := discoverLegacyArtifacts(tx.paths)
	if err != nil {
		return err
	}
	tx.legacyInstallDirs = legacyInstallDirs
	tx.legacyDataDirs = legacyDataDirs
	previousIdentities, unresolvedDataDirs, err := installedIdentityInventory(tx.paths, legacyDataDirs)
	if err != nil {
		return err
	}
	// ADR-0124
	if len(unresolvedDataDirs) > 0 {
		fixedDataDirIsOnlyUnresolved := len(unresolvedDataDirs) == 1 &&
			strings.EqualFold(filepath.Clean(unresolvedDataDirs[0]), filepath.Clean(tx.paths.DataDir))
		if !allowOrphanQuarantine || !fixedDataDirIsOnlyUnresolved {
			return fmt.Errorf("device identity in %s has no valid channel and API provenance", unresolvedDataDirs[0])
		}
		tx.quarantineOldState = true
	}
	tx.previousIdentities = previousIdentities
	return nil
}

func captureDirectorySecurity(path string) (*namedSecuritySnapshot, bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !isDirectDirectory(info, path) {
		return nil, false, errors.New("path is not a safe directory")
	}
	snapshot, err := captureNamedSecurity(path, windows.SE_FILE_OBJECT)
	return snapshot, true, err
}

func captureNamedSecurity(path string, objectType windows.SE_OBJECT_TYPE) (*namedSecuritySnapshot, error) {
	descriptor, err := windows.GetNamedSecurityInfo(
		path,
		objectType,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return nil, err
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return nil, err
	}
	snapshot := &namedSecuritySnapshot{
		SDDL:      descriptor.String(),
		Protected: control&windows.SE_DACL_PROTECTED != 0,
	}
	if err := validateNamedSecuritySnapshot(snapshot); err != nil {
		return nil, err
	}
	return snapshot, nil
}

// ADR-0124
func applyNamedSecurity(path string, objectType windows.SE_OBJECT_TYPE, snapshot *namedSecuritySnapshot) error {
	if err := validateNamedSecuritySnapshot(snapshot); err != nil {
		return err
	}
	descriptor, err := windows.SecurityDescriptorFromString(snapshot.SDDL)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("extract snapshot DACL: %w", err)
	}
	if dacl == nil {
		return errors.New("security snapshot has no DACL")
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("extract snapshot owner: %w", err)
	}
	group, _, err := descriptor.Group()
	if err != nil {
		return fmt.Errorf("extract snapshot group: %w", err)
	}
	information := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION | windows.OWNER_SECURITY_INFORMATION)
	if group != nil {
		information |= windows.GROUP_SECURITY_INFORMATION
	}
	if err := withRestorePrivilege(func() error {
		if err := windows.SetNamedSecurityInfo(path, objectType, information, owner, group, dacl, nil); err != nil {
			return err
		}
		if snapshot.Protected {
			return nil
		}
		return windows.SetNamedSecurityInfo(
			path,
			objectType,
			windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION,
			nil,
			nil,
			dacl,
			nil,
		)
	}); err != nil {
		return err
	}
	restored, err := captureNamedSecurity(path, objectType)
	if err != nil {
		return fmt.Errorf("verify restored security: %w", err)
	}
	if !namedSecuritySnapshotsEquivalent(restored, snapshot) {
		return fmt.Errorf(
			"restored security does not match the transaction snapshot: restored=%q protected=%t snapshot=%q protected=%t",
			restored.SDDL,
			restored.Protected,
			snapshot.SDDL,
			snapshot.Protected,
		)
	}
	return nil
}

func namedSecuritySnapshotsEquivalent(left, right *namedSecuritySnapshot) bool {
	if left == nil || right == nil || left.Protected != right.Protected {
		return false
	}
	return normalizeDACLInheritanceMetadata(left.SDDL) == normalizeDACLInheritanceMetadata(right.SDDL)
}

func normalizeDACLInheritanceMetadata(sddl string) string {
	daclStart := strings.Index(sddl, "D:")
	if daclStart < 0 {
		return sddl
	}
	aceStart := strings.Index(sddl[daclStart+2:], "(")
	if aceStart < 0 {
		return sddl
	}
	aceStart += daclStart + 2
	flags := sddl[daclStart+2 : aceStart]
	flags = strings.ReplaceAll(flags, "AI", "")
	return sddl[:daclStart+2] + flags + sddl[aceStart:]
}
