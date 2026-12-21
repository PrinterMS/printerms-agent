//go:build windows

package windowsinstaller

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

type rollbackDirectoryState string

const (
	rollbackDirectoryPending  rollbackDirectoryState = ""
	rollbackDirectoryPrepared rollbackDirectoryState = "prepared"
	rollbackDirectoryRestored rollbackDirectoryState = "restored"
)

type rollbackDirectoryPlan struct {
	name               string
	target             string
	backup             string
	hadPrevious        bool
	replacementCreated bool
	security           *namedSecuritySnapshot
	state              *rollbackDirectoryState
}

type rollbackDirectoryPresence struct {
	backup    bool
	restoring bool
	target    bool
}

func validRollbackDirectoryState(state rollbackDirectoryState) bool {
	return state == rollbackDirectoryPending || state == rollbackDirectoryPrepared || state == rollbackDirectoryRestored
}

func rollbackRestoringPath(backup string) string {
	return backup + ".restoring"
}

func inspectRollbackDirectory(path string) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !isDirectDirectory(info, path) {
		return false, errors.New("path is not a safe rollback directory")
	}
	return true, nil
}

func inspectRollbackDirectoryPlan(plan rollbackDirectoryPlan) (rollbackDirectoryPresence, error) {
	backupExists, err := inspectRollbackDirectory(plan.backup)
	if err != nil {
		return rollbackDirectoryPresence{}, fmt.Errorf("inspect %s backup: %w", plan.name, err)
	}
	restoringExists, err := inspectRollbackDirectory(rollbackRestoringPath(plan.backup))
	if err != nil {
		return rollbackDirectoryPresence{}, fmt.Errorf("inspect %s restoring directory: %w", plan.name, err)
	}
	targetExists, err := inspectRollbackDirectory(plan.target)
	if err != nil {
		return rollbackDirectoryPresence{}, fmt.Errorf("inspect %s target: %w", plan.name, err)
	}
	return rollbackDirectoryPresence{backup: backupExists, restoring: restoringExists, target: targetExists}, nil
}

func (tx *transaction) persistRollbackDirectoryState(state *rollbackDirectoryState, next rollbackDirectoryState) error {
	*state = next
	if err := tx.persistJournal(transactionPhaseRollback); err != nil {
		return fmt.Errorf("persist %s rollback state: %w", next, err)
	}
	return nil
}

func (tx *transaction) restoreTransactionDirectory(plan rollbackDirectoryPlan) error {
	if plan.state == nil || !validRollbackDirectoryState(*plan.state) {
		return fmt.Errorf("%s rollback state is invalid", plan.name)
	}
	if !plan.hadPrevious {
		if *plan.state != rollbackDirectoryPending {
			return fmt.Errorf("%s rollback recorded a previous directory that never existed", plan.name)
		}
		if plan.replacementCreated {
			return safeRemoveTree(plan.target)
		}
		return nil
	}

	switch *plan.state {
	case rollbackDirectoryPending:
		if err := tx.prepareRollbackDirectory(plan); err != nil {
			return err
		}
		if *plan.state == rollbackDirectoryRestored {
			return nil
		}
		return tx.finishPreparedRollbackDirectory(plan)
	case rollbackDirectoryPrepared:
		return tx.finishPreparedRollbackDirectory(plan)
	case rollbackDirectoryRestored:
		return verifyRestoredRollbackDirectory(plan)
	default:
		return fmt.Errorf("%s rollback state is unsupported", plan.name)
	}
}

func (tx *transaction) prepareRollbackDirectory(plan rollbackDirectoryPlan) error {
	presence, err := inspectRollbackDirectoryPlan(plan)
	if err != nil {
		return err
	}
	if presence.restoring {
		if presence.backup || presence.target {
			return fmt.Errorf("%s rollback has ambiguous backup, restoring, and target paths", plan.name)
		}
		return tx.persistRollbackDirectoryState(plan.state, rollbackDirectoryPrepared)
	}
	if presence.backup {
		return tx.moveRollbackBackupToPrepared(plan, presence.target)
	}
	if plan.replacementCreated {
		return fmt.Errorf("%s rollback backup is missing while the replacement state is still pending", plan.name)
	}
	if !presence.target {
		return fmt.Errorf("%s rollback backup and original target are both missing", plan.name)
	}
	if err := applyNamedSecurity(plan.target, windows.SE_FILE_OBJECT, plan.security); err != nil {
		return fmt.Errorf("restore %s directory security: %w", plan.name, err)
	}
	return tx.persistRollbackDirectoryState(plan.state, rollbackDirectoryRestored)
}

func (tx *transaction) moveRollbackBackupToPrepared(plan rollbackDirectoryPlan, targetExists bool) error {
	if plan.replacementCreated {
		if err := safeRemoveTree(plan.target); err != nil {
			return fmt.Errorf("remove replacement %s directory: %w", plan.name, err)
		}
	} else if targetExists {
		return fmt.Errorf("%s rollback backup and original target both exist", plan.name)
	}
	if err := os.Rename(plan.backup, rollbackRestoringPath(plan.backup)); err != nil {
		return fmt.Errorf("prepare %s rollback directory: %w", plan.name, err)
	}
	return tx.persistRollbackDirectoryState(plan.state, rollbackDirectoryPrepared)
}

func (tx *transaction) finishPreparedRollbackDirectory(plan rollbackDirectoryPlan) error {
	presence, err := inspectRollbackDirectoryPlan(plan)
	if err != nil {
		return err
	}
	if presence.backup || presence.restoring == presence.target {
		return fmt.Errorf("%s prepared rollback paths are ambiguous", plan.name)
	}
	if presence.restoring {
		if err := os.Rename(rollbackRestoringPath(plan.backup), plan.target); err != nil {
			return fmt.Errorf("restore prepared %s directory: %w", plan.name, err)
		}
	}
	if err := applyNamedSecurity(plan.target, windows.SE_FILE_OBJECT, plan.security); err != nil {
		return fmt.Errorf("restore %s directory security: %w", plan.name, err)
	}
	return tx.persistRollbackDirectoryState(plan.state, rollbackDirectoryRestored)
}

func verifyRestoredRollbackDirectory(plan rollbackDirectoryPlan) error {
	presence, err := inspectRollbackDirectoryPlan(plan)
	if err != nil {
		return err
	}
	if presence.backup || presence.restoring || !presence.target {
		return fmt.Errorf("%s restored rollback paths do not match the journal", plan.name)
	}
	if err := applyNamedSecurity(plan.target, windows.SE_FILE_OBJECT, plan.security); err != nil {
		return fmt.Errorf("verify restored %s directory security: %w", plan.name, err)
	}
	return nil
}
