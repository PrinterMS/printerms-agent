// ADR-0060
package signcli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/signedenvelope"
)

type SignTool[Root any] struct {
	Command                                string
	PayloadFlag, PayloadUsage, PayloadNoun string
	OutUsage, TrustRootUsage, KeyUsage     string
	MaxPayloadBytes                        int64
	RootUpFront                            bool
	MissingArgsError                       string
	OutRequiredError                       string
	CombinedError                          string
	RejectDuplicateKeys                    bool
	ParseRoot                              func(encoded string) (Root, error)
	Validate                               func(payload []byte, root Root, now time.Time) error
	Message                                func(payload []byte) []byte
	Assemble                               func(payload []byte, signatures []signedenvelope.Signature, now time.Time, root Root) ([]byte, error)
	Sign                                   func(payload []byte, signers []signedenvelope.PrivateSigner, now time.Time, root Root) ([]byte, error)
	MLDSAMu                                func(payload []byte, root Root) map[string][]byte
}

func (tool SignTool[Root]) Run(args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet(tool.Command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	payloadPath := flags.String(tool.PayloadFlag, "", tool.PayloadUsage)
	rootPath := flags.String("trust-root", "", tool.TrustRootUsage)
	outputPath := flags.String("out", "", tool.OutUsage)
	messageOutputPath := flags.String("message-out", "", "new output path for the domain-separated signing message")
	var keys repeatedFlag
	var signatures repeatedFlag
	var muOutputs repeatedFlag
	flags.Var(&keys, "key", tool.KeyUsage)
	flags.Var(&signatures, "signature", "detached base64 signature in key-id=/path/to/signature form, or key-id/alg=/path for a hybrid root (repeatable)")
	flags.Var(&muOutputs, "mu-out", "new output path for one ML-DSA-65 key's 64-byte external mu in key-id=/path form, for a hybrid root (repeatable)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || strings.TrimSpace(*payloadPath) == "" || (tool.RootUpFront && strings.TrimSpace(*rootPath) == "") {
		return errors.New(tool.MissingArgsError)
	}
	payload, err := readRegularFile(*payloadPath, tool.MaxPayloadBytes, false)
	if err != nil {
		return fmt.Errorf("read %s: %w", tool.PayloadNoun, err)
	}
	var root Root
	if tool.RootUpFront {
		if root, err = tool.loadRoot(*rootPath); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*messageOutputPath) != "" || len(muOutputs) != 0 {
		if strings.TrimSpace(*outputPath) != "" || len(keys) != 0 || len(signatures) != 0 {
			return errors.New("-message-out and -mu-out cannot be combined with -out, -key, or -signature")
		}
		if len(muOutputs) != 0 && !tool.RootUpFront {
			if strings.TrimSpace(*rootPath) == "" {
				return errors.New("-trust-root is required with -mu-out")
			}
			if root, err = tool.loadRoot(*rootPath); err != nil {
				return err
			}
		}
		if err := tool.Validate(payload, root, now); err != nil {
			return fmt.Errorf("validate %s for signing: %w", tool.PayloadNoun, err)
		}
		return tool.writeSigningInputs(payload, root, *messageOutputPath, muOutputs)
	}
	if strings.TrimSpace(*outputPath) == "" {
		return errors.New(tool.OutRequiredError)
	}
	if len(keys) == 0 && len(signatures) == 0 {
		return errors.New("at least one -key or -signature is required")
	}
	if len(keys) != 0 && len(signatures) != 0 {
		return errors.New(tool.CombinedError)
	}
	if !tool.RootUpFront {
		if strings.TrimSpace(*rootPath) == "" {
			if len(signatures) != 0 {
				return errors.New("-trust-root is required with -signature")
			}
			return errors.New("-trust-root is required with -key")
		}
		if root, err = tool.loadRoot(*rootPath); err != nil {
			return err
		}
	}
	var envelope []byte
	if len(signatures) != 0 {
		detached, loadErr := loadSignatures(signatures)
		if loadErr != nil {
			return loadErr
		}
		if envelope, err = tool.Assemble(payload, detached, now, root); err != nil {
			return fmt.Errorf("assemble %s: %w", tool.PayloadNoun, err)
		}
	} else {
		signers, loadErr := tool.loadSigners(keys)
		if loadErr != nil {
			return loadErr
		}
		if envelope, err = tool.Sign(payload, signers, now, root); err != nil {
			return fmt.Errorf("sign %s: %w", tool.PayloadNoun, err)
		}
	}
	if err := writeNewFile(*outputPath, envelope, 0o600); err != nil {
		return fmt.Errorf("write envelope: %w", err)
	}
	return nil
}

func (tool SignTool[Root]) writeSigningInputs(payload []byte, root Root, messagePath string, muOutputs []string) error {
	mus := map[string][]byte{}
	if len(muOutputs) != 0 {
		mus = tool.MLDSAMu(payload, root)
		if len(mus) == 0 {
			return errors.New("-mu-out needs a hybrid trust root with ML-DSA-65 keys")
		}
	}
	paths := make(map[string]string, len(muOutputs))
	for _, specification := range muOutputs {
		keyID, path, err := parseFileSpecification(specification, "-mu-out", "/path/to/mu")
		if err != nil {
			return err
		}
		if _, exists := paths[keyID]; exists {
			return fmt.Errorf("duplicate -mu-out key id %q", keyID)
		}
		if _, trusted := mus[keyID]; !trusted {
			return fmt.Errorf("-mu-out key %q is not an ML-DSA-65 key of the trust root", keyID)
		}
		paths[keyID] = path
	}
	if strings.TrimSpace(messagePath) != "" {
		if err := writeNewFile(messagePath, tool.Message(payload), 0o600); err != nil {
			return fmt.Errorf("write signing message: %w", err)
		}
	}
	for keyID, path := range paths {
		if err := writeNewFile(path, mus[keyID], 0o600); err != nil {
			return fmt.Errorf("write external mu for %q: %w", keyID, err)
		}
	}
	return nil
}

func (tool SignTool[Root]) loadRoot(path string) (Root, error) {
	var zero Root
	encoded, err := readRegularFile(path, maxTrustRootBytes, false)
	if err != nil {
		return zero, fmt.Errorf("read trust root: %w", err)
	}
	root, err := tool.ParseRoot(strings.TrimSpace(string(encoded)))
	if err != nil {
		return zero, fmt.Errorf("parse trust root: %w", err)
	}
	return root, nil
}

func (tool SignTool[Root]) loadSigners(specifications []string) ([]signedenvelope.PrivateSigner, error) {
	signers := make([]signedenvelope.PrivateSigner, 0, len(specifications))
	byID := make(map[string]int, len(specifications))
	for _, specification := range specifications {
		keyID, path, err := parseFileSpecification(specification, "-key", "/path/to/key.pem")
		if err != nil {
			return nil, err
		}
		privateKey, mldsaKey, err := loadPrivateKey(path)
		if err != nil {
			return nil, fmt.Errorf("load private key %q: %w", keyID, err)
		}
		index, exists := byID[keyID]
		if !exists || (!tool.RejectDuplicateKeys && privateKey != nil && signers[index].PrivateKey != nil) {
			signers = append(signers, signedenvelope.PrivateSigner{KeyID: keyID})
			index = len(signers) - 1
			byID[keyID] = index
		}
		signer := &signers[index]
		if (privateKey != nil && signer.PrivateKey != nil) || (mldsaKey != nil && signer.MLDSA != nil) {
			return nil, fmt.Errorf("duplicate key id %q", keyID)
		}
		if privateKey != nil {
			signer.PrivateKey = privateKey
		} else {
			signer.MLDSA = mldsaKey
		}
	}
	return signers, nil
}

func loadSignatures(specifications []string) ([]signedenvelope.Signature, error) {
	result := make([]signedenvelope.Signature, 0, len(specifications))
	seen := make(map[string]struct{}, len(specifications))
	for _, specification := range specifications {
		name, path, err := parseFileSpecification(specification, "-signature", "/path/to/signature")
		if err != nil {
			return nil, err
		}
		if _, exists := seen[name]; exists {
			return nil, fmt.Errorf("duplicate key id %q", name)
		}
		seen[name] = struct{}{}
		keyID, alg, _ := strings.Cut(name, "/")
		raw, err := readRegularFile(path, maxDetachedSignatureBytes, false)
		if err != nil {
			return nil, fmt.Errorf("read detached signature %q: %w", name, err)
		}
		result = append(result, signedenvelope.Signature{KeyID: keyID, Alg: alg, SignatureBase64: strings.TrimSpace(string(raw))})
	}
	return result, nil
}
