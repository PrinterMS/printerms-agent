//go:build !windows

package agentupdate

import (
	"errors"
	"syscall"
)

func platformFileDetail(err error) string {
	if errors.Is(err, syscall.ETXTBSY) || errors.Is(err, syscall.EBUSY) {
		return DetailFileLocked
	}
	return ""
}
