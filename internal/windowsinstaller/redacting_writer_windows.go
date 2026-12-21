//go:build windows

// ADR-0124
package windowsinstaller

import "io"

type redactingWriter struct{ destination io.Writer }

func (w redactingWriter) Write(payload []byte) (int, error) {
	redacted := []byte(RedactSecrets(string(payload)))
	if _, err := w.destination.Write(redacted); err != nil {
		return 0, err
	}
	return len(payload), nil
}
