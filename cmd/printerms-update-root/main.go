package main

import (
	"fmt"
	"io"
	"os"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/signedenvelope/signcli"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "printerms-update-root:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	return signcli.RootTool{
		Command:             "printerms-update-root",
		ThresholdUsage:      fmt.Sprintf("minimum number of valid update signatures (at least %d)", agentupdate.MinTrustRootThreshold),
		VerifyUsage:         "validate an existing base64 update trust root and exit",
		KeyUsage:            "trusted update key in key-id=/path/to/public-key.pem form (repeatable)",
		OriginUsage:         "allowed HTTPS artifact origin such as https://updates.printerms.com (repeatable)",
		VerifyCombinedError: "-verify cannot be combined with -threshold, -key, -origin, or -out",
		RequiredError:       "-threshold, at least one -key, and at least one -origin are required",
		MinThreshold:        agentupdate.MinTrustRootThreshold,
		BelowMinimumSuffix:  "; a single key must not authorize agent updates",
		RootNoun:            "update trust root",
		Parse: func(encoded string) error {
			_, err := agentupdate.ParseTrustRoot(encoded)
			return err
		},
		Encode:       agentupdate.EncodeTrustRoot,
		EncodeHybrid: agentupdate.EncodeHybridTrustRoot,
	}.Run(args, stdout, stderr)
}
