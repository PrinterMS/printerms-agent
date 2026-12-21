//go:build windows && !setupdev

package windowsinstaller

import (
	"io/fs"

	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

func setupAssetServer(_ ReleaseInfo, assets fs.FS) *assetserver.Options {
	return &assetserver.Options{Assets: assets}
}
