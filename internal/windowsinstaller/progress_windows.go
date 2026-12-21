//go:build windows

package windowsinstaller

func report(progress ProgressFunc, update Progress) {
	if progress != nil {
		progress(update)
	}
}
