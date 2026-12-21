package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"io"
	"os"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/signedenvelope/signcli"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "printerms-modeldefs-root:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	return signcli.RootTool{
		Command:             "printerms-modeldefs-root",
		ThresholdUsage:      "minimum number of valid signatures",
		VerifyUsage:         "validate an existing base64 trust root and exit",
		KeyUsage:            "trusted key in key-id=/path/to/public-key.pem form (repeatable)",
		VerifyCombinedError: "-verify cannot be combined with -threshold, -key, or -out",
		RequiredError:       "-threshold and at least one -key are required",
		MinThreshold:        modeldefs.MinTrustRootThreshold,
		RootNoun:            "trust root",
		Parse: func(encoded string) error {
			_, err := modeldefs.ParseTrustRoot(encoded)
			return err
		},
		Encode: func(threshold int, keys map[string]ed25519.PublicKey, _ []string) (string, error) {
			return modeldefs.EncodeTrustRoot(threshold, keys)
		},
		EncodeHybrid: func(threshold int, keys map[string]ed25519.PublicKey, mldsaKeys map[string]*mldsa.PublicKey, _ []string) (string, error) {
			return modeldefs.EncodeHybridTrustRoot(threshold, keys, mldsaKeys)
		},
	}.Run(args, stdout, stderr)
}
