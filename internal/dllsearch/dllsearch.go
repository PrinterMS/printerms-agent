package dllsearch

const loadLibrarySearchSystem32 uint32 = 0x00000800

var applied bool

// ADR-0062
func Applied() bool {
	return applied
}

// ADR-0062
func restrict(setDefaultDllDirectories func(flags uint32) error) error {
	if err := setDefaultDllDirectories(loadLibrarySearchSystem32); err != nil {
		return err
	}
	applied = true
	return nil
}
