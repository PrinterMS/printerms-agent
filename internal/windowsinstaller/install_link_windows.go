//go:build windows

package windowsinstaller

import "github.com/PrinterMS/printerms-agent/internal/client"

func installLinkAPIFor(release ReleaseInfo, token string) installLinkAPI {
	if token == "" {
		return nil
	}
	return client.New(release.ServerURL, release.Version)
}
