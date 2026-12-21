//go:build windows

// ADR-0088
package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPendingTransactionIsTrueForEveryWindowsProtocolMarker(t *testing.T) {
	names := map[string]func(windowsUpdateMarkers) string{
		"request":  func(m windowsUpdateMarkers) string { return m.request },
		"pending":  func(m windowsUpdateMarkers) string { return m.pending },
		"commit":   func(m windowsUpdateMarkers) string { return m.commit },
		"accepted": func(m windowsUpdateMarkers) string { return m.accepted },
		"armed":    func(m windowsUpdateMarkers) string { return m.armed },
	}
	for name, pick := range names {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			path := pick(windowsUpdateProtocolPaths(directory))
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if !PendingTransaction(directory) {
				t.Fatalf("PendingTransaction = false while %s exists", filepath.Base(path))
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if PendingTransaction(directory) {
				t.Fatalf("PendingTransaction = true after %s was removed", filepath.Base(path))
			}
		})
	}
}
