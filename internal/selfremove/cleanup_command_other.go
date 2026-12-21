//go:build !windows

package selfremove

import "fmt"

func RunCleanup(string) error {
	return fmt.Errorf("windows cleanup mode is unavailable on this platform")
}
