//go:build windows

package dllsearch

import "syscall"

var procSetDefaultDllDirectories = syscall.NewLazyDLL("kernel32.dll").NewProc("SetDefaultDllDirectories")

var exitProcess = syscall.Exit

// ADR-0062
func init() {
	if err := restrict(setDefaultDllDirectories); err != nil {
		failClosed(err)
	}
}

func setDefaultDllDirectories(flags uint32) error {
	if err := procSetDefaultDllDirectories.Find(); err != nil {
		return err
	}
	if ok, _, callErr := procSetDefaultDllDirectories.Call(uintptr(flags)); ok == 0 {
		return callErr
	}
	return nil
}

// ADR-0062
func failClosed(err error) {
	message := "PrinterMS cannot start safely: the DLL search path could not be limited to System32: " + err.Error() + "\r\n"
	_, _ = syscall.Write(syscall.Stderr, []byte(message))
	exitProcess(1)
}
