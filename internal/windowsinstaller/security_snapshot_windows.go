//go:build windows

package windowsinstaller

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	maximumSecuritySnapshotBytes = 64 << 10
	restorePrivilegeName         = "SeRestorePrivilege"
	backupPrivilegeName          = "SeBackupPrivilege"
)

func validateNamedSecuritySnapshot(snapshot *namedSecuritySnapshot) error {
	if snapshot == nil || strings.TrimSpace(snapshot.SDDL) == "" {
		return errors.New("missing security snapshot")
	}
	if len(snapshot.SDDL) > maximumSecuritySnapshotBytes || strings.ContainsAny(snapshot.SDDL, "\r\n") {
		return errors.New("security snapshot SDDL is invalid")
	}
	descriptor, err := windows.SecurityDescriptorFromString(snapshot.SDDL)
	if err != nil {
		return fmt.Errorf("parse security snapshot: %w", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.IsValid() {
		return errors.New("security snapshot has no valid owner")
	}
	group, _, err := descriptor.Group()
	if err != nil {
		return fmt.Errorf("extract security snapshot group: %w", err)
	}
	if group != nil && !group.IsValid() {
		return errors.New("security snapshot has an invalid group")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("security snapshot has no DACL")
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return fmt.Errorf("read security snapshot control: %w", err)
	}
	if snapshot.Protected != (control&windows.SE_DACL_PROTECTED != 0) {
		return errors.New("security snapshot DACL protection is inconsistent")
	}
	return nil
}

func (tx *transaction) restorePreservedTokenSecurity() error {
	if !tx.preserveIdentity {
		if tx.preservedTokenSecurity != nil {
			return errors.New("fresh-install transaction contains preserved token security")
		}
		return nil
	}
	if _, err := readFixedDeviceToken(tx.paths.DataDir); err != nil {
		return fmt.Errorf("validate preserved device token before security restore: %w", err)
	}
	tokenPath := filepath.Join(tx.paths.DataDir, deviceTokenFile)
	if err := applyNamedSecurity(tokenPath, windows.SE_FILE_OBJECT, tx.preservedTokenSecurity); err != nil {
		return fmt.Errorf("restore preserved device token security: %w", err)
	}
	return nil
}

func withRestorePrivilege(action func() error) error {
	return withSecurityPrivilege(restorePrivilegeName, "restore", action)
}

func withBackupPrivilege(action func() error) error {
	return withSecurityPrivilege(backupPrivilegeName, "backup", action)
}

func withSecurityPrivilege(privilegeNameValue, operation string, action func() error) error {
	var token windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES,
		&token,
	); err != nil {
		return fmt.Errorf("open process token for security %s: %w", operation, err)
	}
	defer token.Close() //nolint:errcheck // best-effort handle close after the privileged operation

	privilegeName, err := windows.UTF16PtrFromString(privilegeNameValue)
	if err != nil {
		return err
	}
	var privilege windows.LUID
	if err := windows.LookupPrivilegeValue(nil, privilegeName, &privilege); err != nil {
		return fmt.Errorf("resolve security %s privilege: %w", operation, err)
	}
	requested := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{{
			Luid:       privilege,
			Attributes: windows.SE_PRIVILEGE_ENABLED,
		}},
	}
	var previous windows.Tokenprivileges
	var previousBytes uint32
	if err := windows.AdjustTokenPrivileges(
		token,
		false,
		&requested,
		uint32(unsafe.Sizeof(previous)),
		&previous,
		&previousBytes,
	); err != nil {
		return fmt.Errorf("enable security %s privilege: %w", operation, err)
	}
	if err := windows.GetLastError(); errors.Is(err, windows.ERROR_NOT_ALL_ASSIGNED) {
		return fmt.Errorf("security %s privilege is unavailable", operation)
	}

	actionErr := action()
	restoreErr := windows.AdjustTokenPrivileges(token, false, &previous, 0, nil, nil)
	if restoreErr != nil {
		restoreErr = fmt.Errorf("restore process security privilege after %s: %w", operation, restoreErr)
	}
	return errors.Join(actionErr, restoreErr)
}
