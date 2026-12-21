//go:build windows

package windowsinstaller

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
)

const maximumWindowsPathCodeUnits = 32_768

// ADR-0124
type protectedTreeLock struct {
	handles []windows.Handle
}

func (lock *protectedTreeLock) close() {
	for index := len(lock.handles) - 1; index >= 0; index-- {
		_ = windows.CloseHandle(lock.handles[index])
	}
	lock.handles = nil
}

func lockProtectedTreeForRemoval(path string) (*protectedTreeLock, error) {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	volume := filepath.VolumeName(cleaned)
	if !filepath.IsAbs(cleaned) || len(volume) != 2 || volume[1] != ':' || strings.ContainsAny(cleaned, "\r\n") {
		return nil, errors.New("managed removal path is not an absolute local Windows path")
	}
	volumeRoot := volume + string(filepath.Separator)
	relative, err := filepath.Rel(volumeRoot, cleaned)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, errors.New("managed removal path escapes its local volume")
	}
	components := strings.Split(relative, string(filepath.Separator))

	lock := &protectedTreeLock{}
	fail := func(cause error) (*protectedTreeLock, error) {
		lock.close()
		return nil, cause
	}
	current := volumeRoot
	foundPrinterMSAnchor := false
	for index, component := range components {
		if component == "" || component == "." || component == ".." {
			return fail(errors.New("managed removal path contains an unsafe component"))
		}
		current = filepath.Join(current, component)
		isTarget := index == len(components)-1
		handle, openErr := openDirectoryNoFollow(current, isTarget)
		if openErr != nil {
			return fail(fmt.Errorf("open managed removal component %s: %w", current, openErr))
		}

		var information windows.ByHandleFileInformation
		if infoErr := windows.GetFileInformationByHandle(handle, &information); infoErr != nil {
			_ = windows.CloseHandle(handle)
			return fail(fmt.Errorf("inspect managed removal component %s: %w", current, infoErr))
		}
		if information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
			information.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			_ = windows.CloseHandle(handle)
			return fail(fmt.Errorf("managed removal component is not a direct directory: %s", current))
		}
		canonical, canonicalErr := canonicalPathFromHandle(handle)
		foundPrinterMSAnchor = foundPrinterMSAnchor || isPrinterMSComponent(component)
		if canonicalErr != nil || (foundPrinterMSAnchor && !managedCanonicalPathMatches(current, canonical)) {
			_ = windows.CloseHandle(handle)
			if canonicalErr != nil {
				return fail(fmt.Errorf("canonicalize managed removal component %s: %w", current, canonicalErr))
			}
			return fail(fmt.Errorf("managed removal component uses a path alias: %s", current))
		}
		if foundPrinterMSAnchor && !isTarget {
			descriptor, descriptorErr := windows.GetSecurityInfo(
				handle,
				windows.SE_FILE_OBJECT,
				windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
			)
			if descriptorErr != nil {
				_ = windows.CloseHandle(handle)
				return fail(fmt.Errorf("read managed removal ACL for %s: %w", current, descriptorErr))
			}
			if descriptor == nil {
				_ = windows.CloseHandle(handle)
				return fail(fmt.Errorf("managed removal ancestor has no security descriptor: %s", current))
			}
			if validationErr := validateAdministratorOnlyDirectoryDescriptor(descriptor, true, true); validationErr != nil {
				_ = windows.CloseHandle(handle)
				return fail(fmt.Errorf("managed removal ancestor is not administrator-only: %s: %w", current, validationErr))
			}
		}

		if isTarget {
			_ = windows.CloseHandle(handle)
		} else {
			lock.handles = append(lock.handles, handle)
		}
	}
	if !foundPrinterMSAnchor {
		return fail(errors.New("managed removal path has no PrinterMS directory anchor"))
	}
	return lock, nil
}

func managedCanonicalPathMatches(requested, canonical string) bool {
	requestedVolume := filepath.VolumeName(requested)
	canonicalVolume := filepath.VolumeName(canonical)
	if requestedVolume == "" || !strings.EqualFold(requestedVolume, canonicalVolume) {
		return false
	}
	requestedRelative, requestedErr := filepath.Rel(requestedVolume+string(filepath.Separator), filepath.Clean(requested))
	canonicalRelative, canonicalErr := filepath.Rel(canonicalVolume+string(filepath.Separator), filepath.Clean(canonical))
	if requestedErr != nil || canonicalErr != nil {
		return false
	}
	requestedComponents := strings.Split(requestedRelative, string(filepath.Separator))
	canonicalComponents := strings.Split(canonicalRelative, string(filepath.Separator))
	requestedAnchor := slices.IndexFunc(requestedComponents, isPrinterMSComponent)
	canonicalAnchor := slices.IndexFunc(canonicalComponents, isPrinterMSComponent)
	if requestedAnchor < 0 || canonicalAnchor < 0 {
		return false
	}
	return slices.EqualFunc(requestedComponents[requestedAnchor:], canonicalComponents[canonicalAnchor:], strings.EqualFold)
}

func isPrinterMSComponent(component string) bool {
	return strings.EqualFold(component, "PrinterMS")
}

func openDirectoryNoFollow(path string, allowDeleteShare bool) (windows.Handle, error) {
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE)
	if allowDeleteShare {
		share |= windows.FILE_SHARE_DELETE
	}
	return windows.CreateFile(
		pointer,
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		share,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
}

func canonicalPathFromHandle(handle windows.Handle) (string, error) {
	buffer := make([]uint16, maximumWindowsPathCodeUnits)
	length, err := windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), 0)
	if err != nil {
		return "", err
	}
	if length == 0 || length >= uint32(len(buffer)) {
		return "", errors.New("canonical Windows path exceeds the supported length")
	}
	canonical := windows.UTF16ToString(buffer[:length])
	if strings.HasPrefix(canonical, `\\?\UNC\`) {
		canonical = `\\` + strings.TrimPrefix(canonical, `\\?\UNC\`)
	} else {
		canonical = strings.TrimPrefix(canonical, `\\?\`)
	}
	return filepath.Clean(canonical), nil
}

// ADR-0124
func removeTreeNoFollow(path string) error {
	parent := filepath.Dir(path)
	base := filepath.Base(path)
	if base == "." || base == string(filepath.Separator) || base == "" {
		return errors.New("managed removal target has no safe parent-relative name")
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return fmt.Errorf("open protected removal parent: %w", err)
	}
	defer func() { _ = root.Close() }()
	if err := root.RemoveAll(base); err != nil {
		return fmt.Errorf("remove protected tree relative to its parent handle: %w", err)
	}
	return nil
}
