//go:build windows

package windowsinstaller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
)

func recoverIncompleteTransaction(ctx context.Context, paths Paths, workspace activationWorkspace, logger *slog.Logger) error {
	journalPath := filepath.Join(workspace.Root, commitJournalFile)
	if _, err := os.Lstat(journalPath); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	journal, err := loadTransactionJournal(journalPath, filepath.Base(workspace.Root), paths)
	if err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	tx := &transaction{
		paths: paths, nonce: journal.Nonce,
		backupInstallDir: paths.InstallDir + ".printerms-rollback-" + journal.Nonce,
		backupDataDir:    paths.DataDir + ".printerms-rollback-" + journal.Nonce,
		hadInstallDir:    journal.HadInstallDir, hadDataDir: journal.HadDataDir,
		createdInstallDir: journal.CreatedInstallDir, createdDataDir: journal.CreatedDataDir,
		installRollbackState: journal.InstallRollbackState, dataRollbackState: journal.DataRollbackState,
		installDirSecurity: journal.InstallDirSecurity, dataDirSecurity: journal.DataDirSecurity,
		preservedTokenSecurity: journal.PreservedTokenSecurity,
		serviceSnapshots:       journal.ServiceSnapshots, registrySnapshot: journal.RegistrySnapshot,
		registryMayBeChanged: journal.RegistryMayBeChanged, journalPath: journalPath,
		legacyInstallDirs: journal.LegacyInstallDirs, legacyDataDirs: journal.LegacyDataDirs,
		previousIdentities: journal.PreviousIdentities, quarantineOldState: journal.QuarantineOldState,
		preserveIdentity: journal.PreserveIdentity, preservedIdentityHash: journal.PreservedIdentityHash,
		activationTokenHash: journal.ActivationTokenHash,
		manager:             manager, committed: journal.Committed,
	}
	if journal.Committed {
		if err := tx.finishCommittedTransaction(ctx, workspace, logger); err != nil {
			return fmt.Errorf("finish committed transaction cleanup: %w", err)
		}
		logger.Info("finished cleanup for a previously committed installation transaction")
		return nil
	}
	if err := tx.rollback(logger); err != nil {
		return fmt.Errorf("roll back interrupted installation: %w", err)
	}
	logger.Info("recovered an interrupted installation transaction")
	return nil
}

func recoverInstallerTransactions(ctx context.Context, paths Paths, logger *slog.Logger) error {
	candidates, err := scanInstallerTransactionRoots(paths.Transactions)
	if err != nil {
		return err
	}
	for _, candidate := range candidates {
		if !candidate.HasJournal {
			continue
		}
		if err := recoverIncompleteTransaction(ctx, paths, activationWorkspace{Root: candidate.Root}, logger); err != nil {
			return fmt.Errorf("recover transaction %s: %w", filepath.Base(candidate.Root), err)
		}
	}
	return nil
}

func quarantineStatePath(paths Paths, nonce string) (string, error) {
	if !validTransactionName(nonce) {
		return "", errors.New("invalid quarantine transaction nonce")
	}
	installerRoot := filepath.Clean(strings.TrimSpace(paths.InstallerRoot))
	quarantineRoot := filepath.Clean(strings.TrimSpace(paths.Quarantine))
	if !filepath.IsAbs(installerRoot) || !filepath.IsAbs(quarantineRoot) ||
		strings.ContainsAny(installerRoot+quarantineRoot, "\r\n") ||
		!strings.EqualFold(quarantineRoot, filepath.Join(installerRoot, "Quarantine")) {
		return "", errors.New("invalid installer quarantine path")
	}
	destination := filepath.Join(quarantineRoot, nonce, "state")
	if !pathWithin(quarantineRoot, destination) {
		return "", errors.New("installer quarantine path escapes its protected root")
	}
	return destination, nil
}

func (tx *transaction) quarantineUnprovenancedState(logger *slog.Logger) error {
	if !tx.quarantineOldState {
		return nil
	}
	if !tx.committed || !tx.hadDataDir || !tx.createdDataDir {
		return errors.New("orphaned state can only be quarantined after a committed replacement")
	}
	destination, err := quarantineStatePath(tx.paths, tx.nonce)
	if err != nil {
		return err
	}
	if err := createProtectedDirectory(filepath.Dir(destination), systemAdministratorsDirectorySDDL); err != nil {
		return fmt.Errorf("create protected quarantine directory: %w", err)
	}
	if err := createProtectedDirectory(destination, systemAdministratorsDirectorySDDL); err != nil {
		return fmt.Errorf("create protected quarantine state: %w", err)
	}

	sourceInfo, sourceErr := os.Lstat(tx.backupDataDir)
	if sourceErr != nil && !os.IsNotExist(sourceErr) {
		return fmt.Errorf("inspect orphaned rollback state: %w", sourceErr)
	}
	if sourceErr == nil {
		if !isDirectDirectory(sourceInfo, tx.backupDataDir) {
			return errors.New("orphaned rollback state is not a safe directory")
		}
		sourceToken, err := readUnprovenancedTokenMarkerNoFollow(filepath.Join(tx.backupDataDir, deviceTokenFile))
		if err != nil {
			return fmt.Errorf("read orphaned identity marker for quarantine: %w", err)
		}
		destinationTokenPath := filepath.Join(destination, deviceTokenFile)
		if existing, err := readQuarantinedTokenMarker(destinationTokenPath); err == nil {
			if !bytes.Equal(existing, sourceToken) {
				return errors.New("protected quarantine contains a different identity marker")
			}
		} else if os.IsNotExist(err) {
			if err := writeAdministratorOnlyAtomic(destinationTokenPath, sourceToken); err != nil {
				return fmt.Errorf("write protected quarantined identity marker: %w", err)
			}
		} else {
			return err
		}
		if err := safeRemoveTree(tx.backupDataDir); err != nil {
			return fmt.Errorf("remove copied orphaned rollback state: %w", err)
		}
	}
	if err := validateProtectedQuarantineState(destination); err != nil {
		return err
	}
	logger.Warn("preserved an old device identity with missing API provenance in administrator-only quarantine",
		slog.String("path", destination),
	)
	return nil
}

func (tx *transaction) validateQuarantineSource() error {
	if !tx.quarantineOldState {
		return nil
	}
	if !tx.hadDataDir || tx.preserveIdentity {
		return errors.New("orphaned identity quarantine has inconsistent transaction state")
	}
	_, err := readUnprovenancedTokenMarkerNoFollow(filepath.Join(tx.paths.DataDir, deviceTokenFile))
	return err
}

// ADR-0124
func readUnprovenancedTokenMarkerNoFollow(path string) ([]byte, error) {
	return readDeviceTokenMarkerNoFollow(path)
}

func openDeviceTokenMarkerNoFollow(path string) (*os.File, error) {
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var handle windows.Handle
	err = withBackupPrivilege(func() error {
		var openErr error
		handle, openErr = windows.CreateFile(
			pointer,
			windows.GENERIC_READ,
			windows.FILE_SHARE_READ,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_BACKUP_SEMANTICS|
				windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN,
			0,
		)
		return openErr
	})
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("open device identity marker handle")
	}
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &information); err != nil {
		_ = file.Close()
		return nil, err
	}
	if information.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		_ = file.Close()
		return nil, errors.New("device identity marker is not a direct regular file")
	}
	return file, nil
}

func readDeviceTokenMarkerNoFollow(path string) ([]byte, error) {
	file, err := openDeviceTokenMarkerNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maximumDeviceTokenBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > maximumDeviceTokenBytes {
		return nil, errors.New("device identity marker has an unsafe size")
	}
	return raw, nil
}

func readQuarantinedTokenMarker(path string) ([]byte, error) {
	if err := validateAdministratorOnlyFile(path); err != nil {
		return nil, err
	}
	return atomicfile.ReadBounded(path, maximumDeviceTokenBytes)
}

func (tx *transaction) requireQuarantinedState() error {
	if !tx.quarantineOldState {
		return nil
	}
	if _, err := os.Lstat(tx.backupDataDir); err == nil {
		return errors.New("orphaned rollback state has not reached protected quarantine")
	} else if !os.IsNotExist(err) {
		return err
	}
	destination, err := quarantineStatePath(tx.paths, tx.nonce)
	if err != nil {
		return err
	}
	info, err := os.Lstat(destination)
	if err != nil {
		return fmt.Errorf("inspect protected quarantine state: %w", err)
	}
	if !isDirectDirectory(info, destination) {
		return errors.New("protected quarantine state is not a safe directory")
	}
	return validateProtectedQuarantineState(destination)
}

func validateProtectedQuarantineState(root string) error {
	info, err := os.Lstat(root)
	if err != nil || !isDirectDirectory(info, root) {
		return errors.New("protected quarantine state is not a direct directory")
	}
	rootDescriptor, err := windows.GetNamedSecurityInfo(
		root, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return err
	}
	if err := validateAdministratorOnlyDirectoryDescriptor(rootDescriptor, true, false); err != nil {
		return fmt.Errorf("validate protected quarantine root: %w", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	if len(entries) != 1 || entries[0].Name() != deviceTokenFile || entries[0].IsDir() {
		return errors.New("protected quarantine contains an unexpected artifact")
	}
	tokenPath := filepath.Join(root, deviceTokenFile)
	if _, err := readQuarantinedTokenMarker(tokenPath); err != nil {
		return fmt.Errorf("validate protected quarantined identity marker: %w", err)
	}
	tokenDescriptor, err := windows.GetNamedSecurityInfo(
		tokenPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return err
	}
	return validateAdministratorOnlyFileDescriptor(tokenDescriptor, true)
}
