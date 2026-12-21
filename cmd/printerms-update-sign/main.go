package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/signedenvelope/signcli"
)

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "printerms-update-sign:", err)
		os.Exit(1)
	}
}

func run(args []string, stderr io.Writer) error {
	return signcli.SignTool[agentupdate.TrustRoot]{
		Command:             "printerms-update-sign",
		PayloadFlag:         "manifest",
		PayloadUsage:        "path to the unsigned strict-JSON update manifest",
		PayloadNoun:         "manifest",
		OutUsage:            "new output path for the signed update envelope",
		TrustRootUsage:      "path to the base64 update trust root",
		KeyUsage:            "offline update signer in key-id=/path/to/private-key.pem form (repeatable)",
		MaxPayloadBytes:     agentupdate.MaxEnvelopeBytes,
		RootUpFront:         true,
		MissingArgsError:    "-manifest and -trust-root are required and positional arguments are not accepted",
		OutRequiredError:    "-out is required when assembling a signed envelope",
		CombinedError:       "-key and -signature cannot be combined",
		RejectDuplicateKeys: true,
		ParseRoot:           agentupdate.ParseTrustRoot,
		Validate: func(payload []byte, root agentupdate.TrustRoot, now time.Time) error {
			_, err := agentupdate.ValidateManifest(payload, root, now)
			return err
		},
		Message:  agentupdate.SignatureMessage,
		Assemble: agentupdate.Assemble,
		Sign:     agentupdate.Sign,
		MLDSAMu:  agentupdate.MLDSAMu,
	}.Run(args, stderr)
}
