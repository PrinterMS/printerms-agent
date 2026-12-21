//go:build !linux && !windows && !darwin

package selfremove

import "fmt"

func RunPrivilegedHelper(Plan) error {
	return fmt.Errorf("privileged decommission helper is only supported on Linux")
}
