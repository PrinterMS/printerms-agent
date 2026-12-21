package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/signedenvelope"
	"github.com/PrinterMS/printerms-agent/internal/signedenvelope/signcli"
)

// ADR-0063
const drillContext = "PrinterMS signing drill v1\x00"

const drillPayloadPrefix = "PrinterMS signing drill"

const maxDrillBytes = 64 << 10

var errDrillThreshold = errors.New("drill envelope does not meet the trust root's signature threshold")

var drillConfig = signedenvelope.Config{
	Context:               drillContext,
	MaxEnvelopeBytes:      maxDrillBytes,
	MaxPayloadBytes:       4 << 10,
	EnvelopeDepth:         12,
	RootName:              "drill",
	SignerRootName:        "drill",
	EnvelopeName:          "drill",
	AssembledName:         "drill",
	OversizedName:         "drill envelope",
	ErrSignatureThreshold: errDrillThreshold,
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "printerms-signing-drill:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "verify" {
		return verify(args[1:], stdout, stderr)
	}
	return signTool().Run(args, stderr)
}

func signTool() signcli.SignTool[signedenvelope.Root] {
	return signcli.SignTool[signedenvelope.Root]{
		Command:             "printerms-signing-drill",
		PayloadFlag:         "payload",
		PayloadUsage:        `path to the drill text; it must start with "` + drillPayloadPrefix + `"`,
		PayloadNoun:         "drill payload",
		OutUsage:            "new output path for the drill envelope",
		TrustRootUsage:      "path to a base64 hybrid update or model-definition trust root",
		KeyUsage:            "offline signer in key-id=/path/to/private-key.pem form (repeatable; tests only)",
		MaxPayloadBytes:     int64(drillConfig.MaxPayloadBytes),
		RootUpFront:         true,
		MissingArgsError:    "-payload and -trust-root are required and positional arguments are not accepted",
		OutRequiredError:    "-out is required when assembling a drill envelope",
		CombinedError:       "-key and -signature cannot be combined",
		RejectDuplicateKeys: true,
		ParseRoot:           parseHybridRoot,
		Validate: func(payload []byte, _ signedenvelope.Root, _ time.Time) error {
			if !strings.HasPrefix(string(payload), drillPayloadPrefix) {
				return fmt.Errorf("drill payload must start with %q", drillPayloadPrefix)
			}
			return nil
		},
		Message:  drillConfig.Message,
		Assemble: assemble,
		Sign: func(payload []byte, signers []signedenvelope.PrivateSigner, _ time.Time, root signedenvelope.Root) ([]byte, error) {
			signatures, err := drillConfig.SignWith(payload, signers, root)
			if err != nil {
				return nil, err
			}
			return assemble(payload, signatures, time.Time{}, root)
		},
		MLDSAMu: func(payload []byte, root signedenvelope.Root) map[string][]byte {
			mus := make(map[string][]byte, len(root.MLDSA))
			for id, key := range root.MLDSA {
				mus[id] = drillConfig.MLDSAMu(payload, key)
			}
			return mus
		},
	}
}

// ADR-0063
func assemble(payload []byte, signatures []signedenvelope.Signature, _ time.Time, root signedenvelope.Root) ([]byte, error) {
	raw, err := drillConfig.Marshal(payload, signatures, root)
	if err != nil {
		return nil, err
	}
	if _, err := drillConfig.Open(raw, root); err != nil {
		return nil, drillConfig.AssembledError(err)
	}
	return raw, nil
}

// ADR-0063
func parseHybridRoot(encoded string) (signedenvelope.Root, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return signedenvelope.Root{}, fmt.Errorf("decode trust root base64: %w", err)
	}
	var document struct {
		SchemaVersion int                               `json:"schema_version"`
		Threshold     int                               `json:"threshold"`
		Keys          []signedenvelope.EncodedHybridKey `json:"keys"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return signedenvelope.Root{}, fmt.Errorf("decode trust root: %w", err)
	}
	if document.SchemaVersion != signedenvelope.SchemaVersionHybrid {
		return signedenvelope.Root{}, fmt.Errorf("the drill needs a hybrid trust root (schema_version %d)", signedenvelope.SchemaVersionHybrid)
	}
	return signedenvelope.NewHybridRoot(document.Threshold, document.Keys)
}

func verify(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("printerms-signing-drill verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	rootPath := flags.String("trust-root", "", "path to the base64 hybrid trust root")
	envelopePath := flags.String("envelope", "", "path to the drill envelope")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *rootPath == "" || *envelopePath == "" {
		return errors.New("verify needs -trust-root and -envelope")
	}
	encoded, err := os.ReadFile(*rootPath) //nolint:gosec // operator-supplied offline artifact path
	if err != nil {
		return err
	}
	root, err := parseHybridRoot(string(encoded))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*envelopePath) //nolint:gosec // operator-supplied offline artifact path
	if err != nil {
		return err
	}
	if len(raw) > maxDrillBytes {
		return errors.New("drill envelope is oversized")
	}
	payload, err := drillConfig.Open(raw, root)
	if err != nil {
		return err
	}
	var envelope signedenvelope.Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return err
	}
	signers := map[string]struct{}{}
	for _, signature := range envelope.Signatures {
		signers[signature.KeyID] = struct{}{}
	}
	_, _ = fmt.Fprintf(stdout, "drill envelope verified: threshold %d met; signatures present from %s; payload %q\n",
		root.Threshold, strings.Join(slices.Sorted(maps.Keys(signers)), ", "), strings.TrimSpace(string(payload)))
	return nil
}
