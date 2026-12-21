package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/signedenvelope/signcli"
)

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "printerms-modeldefs-sign:", err)
		os.Exit(1)
	}
}

func run(args []string, stderr io.Writer) error {
	return signcli.SignTool[modeldefs.TrustRoot]{
		Command:          "printerms-modeldefs-sign",
		PayloadFlag:      "bundle",
		PayloadUsage:     "path to the unsigned strict-JSON bundle",
		PayloadNoun:      "bundle",
		OutUsage:         "new output path for the signed envelope",
		TrustRootUsage:   "path to the base64 trust root (required with -key or -signature)",
		KeyUsage:         "offline signer in key-id=/path/to/private-key.pem form (repeatable)",
		MaxPayloadBytes:  modeldefs.MaxEnvelopeBytes,
		MissingArgsError: "-bundle is required and positional arguments are not accepted",
		OutRequiredError: "-out is required when creating a signed envelope",
		CombinedError:    "-key and -signature cannot be combined; sign offline keys detached too",
		ParseRoot:        modeldefs.ParseTrustRoot,
		Validate: func(payload []byte, _ modeldefs.TrustRoot, now time.Time) error {
			_, err := modeldefs.ValidatePayload(payload, now)
			return err
		},
		Message:  modeldefs.SignatureMessage,
		Assemble: modeldefs.Assemble,
		Sign:     modeldefs.Sign,
		MLDSAMu:  modeldefs.MLDSAMu,
	}.Run(args, stderr)
}
