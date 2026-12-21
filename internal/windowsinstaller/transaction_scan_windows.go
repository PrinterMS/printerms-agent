//go:build windows

package windowsinstaller

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type installerTransactionCandidate struct {
	Root       string
	HasJournal bool
}

type installerWorkspaceState struct {
	hasActivationState bool
	hasCredential      bool
	hasResume          bool
	resumeIsValid      bool
}

func scanInstallerTransactionRoots(root string) ([]installerTransactionCandidate, error) {
	return scanInstallerTransactionRootsWithLimit(root, maximumResumeCandidates)
}

func scanInstallerTransactionRootsWithLimit(root string, maximumCandidates int) ([]installerTransactionCandidate, error) {
	if maximumCandidates < 1 {
		return nil, errors.New("installer transaction candidate limit is invalid")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}

	candidates := make([]installerTransactionCandidate, 0, min(len(entries), maximumCandidates))
	for _, entry := range entries {
		if !validTransactionName(entry.Name()) {
			continue
		}
		candidate, retained, err := inspectInstallerTransactionRoot(filepath.Join(root, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("inspect installer transaction %s: %w", entry.Name(), err)
		}
		if !retained {
			continue
		}
		candidates = append(candidates, candidate)
		if len(candidates) > maximumCandidates {
			return nil, errors.New("too many protected installer transactions to inspect safely")
		}
	}
	return candidates, nil
}

func inspectInstallerTransactionRoot(root string) (installerTransactionCandidate, bool, error) {
	if err := requireDirectTransactionDirectory(root); err != nil {
		return installerTransactionCandidate{}, false, err
	}
	hasJournal, err := hasProtectedTransactionFile(filepath.Join(root, commitJournalFile))
	if err != nil {
		return installerTransactionCandidate{}, false, fmt.Errorf("inspect transaction journal: %w", err)
	}
	state, err := inspectInstallerWorkspaceArtifacts(root, hasJournal)
	if err != nil {
		return installerTransactionCandidate{}, false, err
	}
	if state.hasCredential {
		if !state.hasActivationState || !state.hasResume || !state.resumeIsValid {
			return installerTransactionCandidate{}, false, errors.New("installer workspace contains a credential without valid activation provenance")
		}
		return installerTransactionCandidate{Root: root, HasJournal: hasJournal}, true, nil
	}
	if state.hasResume && state.resumeIsValid {
		if !state.hasActivationState {
			return installerTransactionCandidate{}, false, errors.New("resumable installer workspace has no complete activation state directory")
		}
		return installerTransactionCandidate{Root: root, HasJournal: hasJournal}, true, nil
	}
	if hasJournal {
		return installerTransactionCandidate{Root: root, HasJournal: true}, true, nil
	}
	if err := safeRemoveTree(root); err != nil {
		return installerTransactionCandidate{}, false, fmt.Errorf("prune inactive journal-less installer workspace: %w", err)
	}
	return installerTransactionCandidate{}, false, nil
}

func requireDirectTransactionDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !isDirectDirectory(info, path) {
		return errors.New("installer transaction path is not a direct directory")
	}
	return nil
}

func hasProtectedTransactionFile(path string) (bool, error) {
	if err := validateAdministratorOnlyFile(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func inspectInstallerWorkspaceArtifacts(root string, hasJournal bool) (installerWorkspaceState, error) {
	state := installerWorkspaceState{}
	entries, err := os.ReadDir(root)
	if err != nil {
		return state, err
	}
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		switch entry.Name() {
		case "activation":
			containsCredential, hasActivationState, err := inspectActivationDirectory(path)
			if err != nil {
				return state, err
			}
			state.hasActivationState = hasActivationState
			state.hasCredential = state.hasCredential || containsCredential
		case activationResumeFile:
			if err := requireProtectedWorkspaceFile(path); err != nil {
				return state, err
			}
			state.hasResume = true
			_, resumeErr := loadActivationResumeRecord(root)
			state.resumeIsValid = resumeErr == nil
		case activationAuthorizationFile:
			if err := requireProtectedWorkspaceFile(path); err != nil {
				return state, err
			}
			state.hasCredential = true
		case AgentExecutableName, stagedSetupFile:
			if err := requireProtectedWorkspaceFile(path); err != nil {
				return state, err
			}
		case commitJournalFile:
			if !hasJournal {
				return state, errors.New("journal-less installer workspace contains an unexpected transaction journal")
			}
			if err := requireProtectedWorkspaceFile(path); err != nil {
				return state, err
			}
		default:
			baseName, isTemporary := administratorOnlyTemporaryBaseName(entry.Name())
			if !isTemporary {
				return state, fmt.Errorf("installer workspace contains unknown artifact %s", entry.Name())
			}
			if err := requireProtectedWorkspaceFile(path); err != nil {
				return state, err
			}
			if baseName == activationAuthorizationFile || baseName == deviceTokenFile {
				return state, errors.New("journal-less installer workspace contains an incomplete private credential replacement")
			}
		}
	}
	return state, nil
}

func inspectActivationDirectory(path string) (bool, bool, error) {
	if err := requireDirectTransactionDirectory(path); err != nil {
		return false, false, fmt.Errorf("inspect activation directory: %w", err)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return false, false, err
	}
	if len(entries) == 0 {
		return false, false, nil
	}
	if len(entries) != 1 || entries[0].Name() != "state" {
		return false, false, errors.New("installer activation directory has an unknown layout")
	}
	hasCredential, err := inspectActivationState(filepath.Join(path, "state"))
	return hasCredential, true, err
}

func inspectActivationState(path string) (bool, error) {
	if err := requireDirectTransactionDirectory(path); err != nil {
		return false, fmt.Errorf("inspect activation state directory: %w", err)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return false, err
	}
	hasCredential := false
	for _, entry := range entries {
		entryPath := filepath.Join(path, entry.Name())
		if entry.Name() == deviceTokenFile {
			if err := requireProtectedWorkspaceFile(entryPath); err != nil {
				return false, err
			}
			hasCredential = true
			continue
		}
		baseName, isTemporary := administratorOnlyTemporaryBaseName(entry.Name())
		if !isTemporary || baseName != deviceTokenFile {
			return false, fmt.Errorf("installer activation state contains unknown artifact %s", entry.Name())
		}
		if err := requireProtectedWorkspaceFile(entryPath); err != nil {
			return false, err
		}
		return false, errors.New("installer workspace contains an incomplete device-token replacement")
	}
	return hasCredential, nil
}

func requireProtectedWorkspaceFile(path string) error {
	if err := validateAdministratorOnlyFile(path); err != nil {
		return fmt.Errorf("validate protected installer workspace file %s: %w", filepath.Base(path), err)
	}
	return nil
}

func administratorOnlyTemporaryBaseName(name string) (string, bool) {
	for _, baseName := range []string{
		AgentExecutableName,
		stagedSetupFile,
		activationResumeFile,
		activationAuthorizationFile,
		commitJournalFile,
		deviceTokenFile,
	} {
		prefix := "." + baseName + ".admin-tmp-"
		if strings.HasPrefix(name, prefix) && validTransactionName(strings.TrimPrefix(name, prefix)) {
			return baseName, true
		}
	}
	return "", false
}
