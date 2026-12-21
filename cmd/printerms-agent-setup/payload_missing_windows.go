//go:build windows && !embeddedpayload

package main

import "errors"

func embeddedAgentPayload() ([]byte, error) {
	return nil, errors.New("this development build has no embedded signed agent payload")
}

func embeddedTrayPayload() []byte {
	return nil
}
