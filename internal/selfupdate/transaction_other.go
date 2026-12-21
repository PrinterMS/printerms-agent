//go:build !windows

package selfupdate

import "errors"

func RunPrivilegedHelperMode(plan Plan) error { return RunPrivilegedHelper(plan) }

func RunPrivilegedTransaction(Plan) error {
	return errors.New("privileged update transaction is unsupported on this operating system")
}

// ADR-0088
func platformTransactionPending(string) bool { return false }
