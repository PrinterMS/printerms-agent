//go:build windows

package atomicfile

import "github.com/PrinterMS/printerms-agent/internal/winfs"

func replaceFile(source, destination string) error {
	return winfs.Replace(source, destination)
}

// ADR-0096
func syncDirectory(string) error {
	return nil
}
