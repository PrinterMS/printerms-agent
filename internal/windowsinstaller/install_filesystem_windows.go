//go:build windows

package windowsinstaller

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	systemAdministratorsDirectorySDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	systemAdministratorsFileSDDL      = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	systemAdministratorsAnchorSDDL    = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
)

func createProtectedDirectory(path, sddl string) error {
	cleaned := filepath.Clean(path)
	volume := filepath.VolumeName(cleaned)
	if volume == "" || !filepath.IsAbs(cleaned) {
		return errors.New("protected directory path is not absolute")
	}
	volumeRoot := volume + string(filepath.Separator)
	relative, err := filepath.Rel(volumeRoot, cleaned)
	if err != nil || relative == "." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("protected directory path escapes its volume")
	}
	current := volumeRoot
	insidePrinterMSRoot := false
	lockedComponents := &protectedTreeLock{}
	defer lockedComponents.close()
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if component == "" || component == "." || component == ".." {
			return errors.New("protected directory path contains an unsafe component")
		}
		current = filepath.Join(current, component)
		insidePrinterMSRoot = insidePrinterMSRoot || isPrinterMSComponent(component)
		directorySDDL := systemAdministratorsAnchorSDDL
		if strings.EqualFold(current, cleaned) {
			directorySDDL = sddl
		}
		info, statErr := os.Lstat(current)
		alreadyExisted := statErr == nil
		if os.IsNotExist(statErr) {
			if !insidePrinterMSRoot {
				return fmt.Errorf("trusted machine directory component is missing: %s", current)
			}
			if err := createDirectoryWithSDDL(current, directorySDDL); err != nil {
				return fmt.Errorf("securely create directory component %s: %w", current, err)
			}
			info, statErr = os.Lstat(current)
		}
		if statErr != nil || !isDirectDirectory(info, current) {
			return fmt.Errorf("protected directory component is unsafe: %s", current)
		}
		if insidePrinterMSRoot {
			handle, openErr := openDirectoryNoFollow(current, false)
			if openErr != nil {
				return fmt.Errorf("pin protected directory component %s: %w", current, openErr)
			}
			lockedComponents.handles = append(lockedComponents.handles, handle)
			canonical, canonicalErr := canonicalPathFromHandle(handle)
			if canonicalErr != nil || !managedCanonicalPathMatches(current, canonical) {
				if canonicalErr != nil {
					return fmt.Errorf("canonicalize protected directory component %s: %w", current, canonicalErr)
				}
				return fmt.Errorf("protected directory component uses a path alias: %s", current)
			}
			if alreadyExisted {
				descriptor, descriptorErr := windows.GetSecurityInfo(
					handle,
					windows.SE_FILE_OBJECT,
					windows.OWNER_SECURITY_INFORMATION,
				)
				if descriptorErr != nil {
					return fmt.Errorf("read protected directory owner for %s: %w", current, descriptorErr)
				}
				if ownerErr := validateAdministratorOnlyOwner(descriptor); ownerErr != nil {
					return fmt.Errorf("refuse pre-existing PrinterMS directory with an untrusted owner %s: %w", current, ownerErr)
				}
			}
			if err := applySDDL(current, windows.SE_FILE_OBJECT, directorySDDL); err != nil {
				return fmt.Errorf("protect directory component %s: %w", current, err)
			}
			descriptor, descriptorErr := windows.GetSecurityInfo(
				handle,
				windows.SE_FILE_OBJECT,
				windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
			)
			if descriptorErr != nil {
				return fmt.Errorf("verify protected directory descriptor for %s: %w", current, descriptorErr)
			}
			allowAnchorFlags := strings.EqualFold(directorySDDL, systemAdministratorsAnchorSDDL)
			if validationErr := validateAdministratorOnlyDirectoryDescriptor(descriptor, true, allowAnchorFlags); validationErr != nil {
				return fmt.Errorf("verify protected directory component %s: %w", current, validationErr)
			}
		}
	}
	if !insidePrinterMSRoot {
		return errors.New("protected directory is outside the PrinterMS machine root")
	}
	return nil
}

func createDirectoryWithSDDL(path, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	return windows.CreateDirectory(pointer, &attributes)
}

func applySDDL(path string, objectType windows.SE_OBJECT_TYPE, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("extract protected DACL: %w", err)
	}
	if dacl == nil {
		return errors.New("protected directory has no DACL")
	}
	securityInformation := windows.SECURITY_INFORMATION(
		windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION,
	)
	var owner *windows.SID
	descriptorOwner, _, ownerErr := descriptor.Owner()
	if ownerErr != nil {
		return fmt.Errorf("extract protected owner: %w", ownerErr)
	}
	if descriptorOwner != nil {
		owner = descriptorOwner
		securityInformation |= windows.OWNER_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(
		path,
		objectType,
		securityInformation,
		owner, nil, dacl, nil,
	)
}

func isDirectDirectory(info os.FileInfo, path string) bool {
	return info.IsDir() && info.Mode()&os.ModeSymlink == 0 && !pathIsReparsePoint(path)
}

func isDirectRegularFile(info os.FileInfo, path string) bool {
	return info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 && !pathIsReparsePoint(path)
}

func pathIsReparsePoint(path string) bool {
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attributes, err := windows.GetFileAttributes(pointer)
	return err != nil || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
