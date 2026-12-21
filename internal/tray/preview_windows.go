//go:build windows && !traydev

package tray

func previewSnapshot() (Snapshot, bool) { return Snapshot{}, false }
