//go:build windows && traydev

package tray

import (
	"os"
	"time"
)

func previewSnapshot() (Snapshot, bool) {
	return PreviewSnapshot(os.Getenv("PRINTERMS_TRAY_PREVIEW"), time.Now())
}
