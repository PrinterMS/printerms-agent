//go:build !windows

package windowsinstaller

import (
	"context"
	"errors"
)

type Paths struct{}

type Result struct{ LogPath string }

func ResolvePaths() (Paths, error) {
	return Paths{}, errors.New("setup is available only on Windows")
}

func Install(context.Context, ReleaseInfo, []byte, InstallOptions, ProgressFunc) (Result, error) {
	return Result{}, errors.New("setup is available only on Windows")
}

func Uninstall(context.Context, ReleaseInfo, ProgressFunc) (Result, error) {
	return Result{}, errors.New("setup is available only on Windows")
}
