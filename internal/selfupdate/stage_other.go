//go:build !linux && !windows && !darwin

package selfupdate

import "errors"

func Supported() bool { return false }

func stagePlatform(Plan) (func() error, error) {
	return nil, errors.New("privileged self-update is not installed on this operating system")
}

func RunPrivilegedHelper(Plan) error {
	return errors.New("privileged self-update helper is unsupported on this operating system")
}
