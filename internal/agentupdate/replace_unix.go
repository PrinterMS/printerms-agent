//go:build !windows

package agentupdate

import "os"

func replaceFile(source, destination string) error {
	return os.Rename(source, destination)
}
