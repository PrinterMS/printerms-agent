//go:build windows

package windowsinstaller

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
)

func (tx *transaction) persistJournal(phase string) error {
	journal := transactionJournal{
		Schema: commitJournalSchema, Nonce: tx.nonce, Phase: phase,
		HadInstallDir: tx.hadInstallDir, HadDataDir: tx.hadDataDir,
		CreatedInstallDir: tx.createdInstallDir, CreatedDataDir: tx.createdDataDir,
		InstallRollbackState: tx.installRollbackState, DataRollbackState: tx.dataRollbackState,
		InstallDirSecurity: tx.installDirSecurity, DataDirSecurity: tx.dataDirSecurity,
		PreservedTokenSecurity: tx.preservedTokenSecurity,
		ServiceSnapshots:       tx.serviceSnapshots, RegistrySnapshot: tx.registrySnapshot,
		RegistryMayBeChanged: tx.registryMayBeChanged, Committed: tx.committed,
		LegacyInstallDirs: tx.legacyInstallDirs, LegacyDataDirs: tx.legacyDataDirs,
		PreviousIdentities: tx.previousIdentities, QuarantineOldState: tx.quarantineOldState,
		PreserveIdentity: tx.preserveIdentity, PreservedIdentityHash: tx.preservedIdentityHash,
		ActivationTokenHash: tx.activationTokenHash,
	}
	encoded, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if len(encoded) > maximumCommitJournalBytes {
		return errors.New("transaction journal exceeds size limit")
	}
	return writeAdministratorOnlyAtomic(tx.journalPath, append(encoded, '\n'))
}

func loadTransactionJournal(path, expectedNonce string, paths Paths) (transactionJournal, error) {
	if err := validateAdministratorOnlyFile(path); err != nil {
		return transactionJournal{}, err
	}
	raw, err := atomicfile.ReadBounded(path, maximumCommitJournalBytes)
	if err != nil {
		return transactionJournal{}, err
	}
	var journal transactionJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return transactionJournal{}, err
	}
	if journal.Schema != commitJournalSchema || journal.Nonce != expectedNonce || !validTransactionName(journal.Nonce) {
		return transactionJournal{}, errors.New("transaction journal identity is invalid")
	}
	if err := validateJournalRollbackState(journal); err != nil {
		return transactionJournal{}, err
	}
	if journal.PreserveIdentity {
		if !sha256Pattern.MatchString(journal.PreservedIdentityHash) || journal.ActivationTokenHash != "" {
			return transactionJournal{}, errors.New("transaction journal preserved identity is invalid")
		}
	} else if journal.PreservedIdentityHash != "" || !sha256Pattern.MatchString(journal.ActivationTokenHash) {
		return transactionJournal{}, errors.New("transaction journal activation identity is invalid")
	}
	if err := validateJournalSecuritySnapshots(journal); err != nil {
		return transactionJournal{}, err
	}
	if err := validateLegacyArtifactPaths(paths, journal.LegacyInstallDirs, journal.LegacyDataDirs); err != nil {
		return transactionJournal{}, err
	}
	if err := validateJournalIdentitySources(paths, journal); err != nil {
		return transactionJournal{}, err
	}
	if journal.QuarantineOldState {
		if !journal.HadDataDir {
			return transactionJournal{}, errors.New("transaction journal quarantines state that did not exist")
		}
		for _, source := range journal.PreviousIdentities {
			if strings.EqualFold(filepath.Clean(source.DataDir), filepath.Clean(paths.DataDir)) {
				return transactionJournal{}, errors.New("transaction journal both identifies and quarantines the fixed device identity")
			}
		}
		if _, err := quarantineStatePath(paths, journal.Nonce); err != nil {
			return transactionJournal{}, err
		}
	}
	return journal, nil
}

func validateJournalRollbackState(journal transactionJournal) error {
	validPhase := slices.Contains([]string{
		transactionPhasePrepared,
		transactionPhaseServicesStopped,
		transactionPhaseFilesIntent,
		transactionPhaseRegistryIntent,
		transactionPhaseRollback,
		transactionPhaseCommitted,
	}, journal.Phase)
	if !validPhase || !validRollbackDirectoryState(journal.InstallRollbackState) || !validRollbackDirectoryState(journal.DataRollbackState) {
		return errors.New("transaction journal rollback state is invalid")
	}
	if !journal.HadInstallDir && journal.InstallRollbackState != rollbackDirectoryPending {
		return errors.New("transaction journal restores an install directory that did not exist")
	}
	if !journal.HadDataDir && journal.DataRollbackState != rollbackDirectoryPending {
		return errors.New("transaction journal restores a state directory that did not exist")
	}
	hasRollbackProgress := journal.InstallRollbackState != rollbackDirectoryPending || journal.DataRollbackState != rollbackDirectoryPending
	if hasRollbackProgress != (journal.Phase == transactionPhaseRollback) || (hasRollbackProgress && journal.Committed) {
		return errors.New("transaction journal phase does not match its rollback progress")
	}
	if journal.Committed != (journal.Phase == transactionPhaseCommitted) {
		return errors.New("transaction journal committed state does not match its phase")
	}
	return nil
}

func validateJournalSecuritySnapshots(journal transactionJournal) error {
	if err := validateOptionalSecuritySnapshot("install directory", journal.HadInstallDir, journal.InstallDirSecurity); err != nil {
		return err
	}
	if err := validateOptionalSecuritySnapshot("state directory", journal.HadDataDir, journal.DataDirSecurity); err != nil {
		return err
	}
	if journal.PreserveIdentity {
		if !journal.HadDataDir {
			return errors.New("identity-preserving journal has no previous state directory")
		}
		if err := validateNamedSecuritySnapshot(journal.PreservedTokenSecurity); err != nil {
			return fmt.Errorf("transaction journal preserved token security is invalid: %w", err)
		}
	} else if journal.PreservedTokenSecurity != nil {
		return errors.New("fresh-install journal contains preserved token security")
	}
	if len(journal.ServiceSnapshots) != len(agentServiceNames) {
		return errors.New("transaction journal contains an unexpected service")
	}
	for _, name := range agentServiceNames {
		snapshot, present := journal.ServiceSnapshots[name]
		if !present {
			return fmt.Errorf("transaction journal is missing service %s", name)
		}
		if snapshot == nil {
			continue
		}
		if err := validateNamedSecuritySnapshot(snapshot.Security); err != nil {
			return fmt.Errorf("transaction journal service %s security is invalid: %w", name, err)
		}
	}
	return nil
}

func validateOptionalSecuritySnapshot(label string, existed bool, snapshot *namedSecuritySnapshot) error {
	if !existed {
		if snapshot != nil {
			return fmt.Errorf("transaction journal contains %s security without the object", label)
		}
		return nil
	}
	if err := validateNamedSecuritySnapshot(snapshot); err != nil {
		return fmt.Errorf("transaction journal %s security is invalid: %w", label, err)
	}
	return nil
}

func validateJournalIdentitySources(paths Paths, journal transactionJournal) error {
	allowedDataDirs := map[string]struct{}{strings.ToLower(filepath.Clean(paths.DataDir)): {}}
	for _, dataDir := range journal.LegacyDataDirs {
		allowedDataDirs[strings.ToLower(filepath.Clean(dataDir))] = struct{}{}
	}
	for _, source := range journal.PreviousIdentities {
		if source.WorkspaceRoot != "" || !filepath.IsAbs(source.DataDir) || filepath.Clean(source.DataDir) != source.DataDir || strings.ContainsAny(source.DataDir, "\r\n") {
			return errors.New("transaction journal contains an invalid identity source path")
		}
		if _, allowed := allowedDataDirs[strings.ToLower(source.DataDir)]; !allowed {
			return errors.New("transaction journal identity source is outside the captured state paths")
		}
		if err := source.identityProvenance().validate(); err != nil {
			return fmt.Errorf("transaction journal contains invalid identity provenance: %w", err)
		}
	}
	return nil
}
