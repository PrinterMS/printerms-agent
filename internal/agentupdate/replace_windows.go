//go:build windows

package agentupdate

import "github.com/PrinterMS/printerms-agent/internal/winfs"

func replaceFile(source, destination string) error {
	return winfs.Replace(source, destination)
}
