//go:build windows

package agentupdate

import (
	"errors"

	"golang.org/x/sys/windows"
)

func platformFileDetail(err error) string {
	switch {
	case errors.Is(err, windows.ERROR_SHARING_VIOLATION), errors.Is(err, windows.ERROR_LOCK_VIOLATION):
		return DetailFileLocked
	case errors.Is(err, windows.ERROR_DISK_FULL), errors.Is(err, windows.ERROR_HANDLE_DISK_FULL):
		return DetailDiskFull
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return DetailAccessDenied
	}
	return ""
}
