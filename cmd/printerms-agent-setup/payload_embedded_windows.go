//go:build windows && embeddedpayload

package main

import (
	_ "embed"
)

//go:embed payload/printerms-agent.exe
var signedAgentPayload []byte

// ADR-0062

//go:embed payload/printerms-agent-tray.exe
var signedTrayPayload []byte

func embeddedAgentPayload() ([]byte, error) {
	return signedAgentPayload, nil
}

func embeddedTrayPayload() []byte {
	return signedTrayPayload
}
