//go:build windows && setupdev

package windowsinstaller

import (
	"fmt"
	"io/fs"
	"os"

	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

const setupDevUIURLEnv = "PRINTERMS_SETUP_DEV_URL"

// ADR-0127
func setupAssetServer(release ReleaseInfo, assets fs.FS) *assetserver.Options {
	embedded := &assetserver.Options{Assets: assets}
	rawURL := os.Getenv(setupDevUIURLEnv)
	if rawURL == "" {
		return embedded
	}
	if !release.Development {
		fmt.Fprintln(os.Stderr, "PrinterMS dev UI ignored: this is not a development build")
		return embedded
	}
	proxy, err := newDevUIProxy(rawURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "PrinterMS dev UI ignored:", err)
		return embedded
	}
	fmt.Fprintln(os.Stderr, "PrinterMS dev UI served from", rawURL)
	return &assetserver.Options{Handler: proxy}
}
