package signcli

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

type RootTool struct {
	Command                            string
	ThresholdUsage, VerifyUsage        string
	KeyUsage                           string
	OriginUsage                        string
	VerifyCombinedError, RequiredError string
	MinThreshold                       int
	BelowMinimumSuffix                 string
	RootNoun                           string
	Parse                              func(encoded string) error
	Encode                             func(threshold int, keys map[string]ed25519.PublicKey, origins []string) (string, error)
	EncodeHybrid                       func(threshold int, keys map[string]ed25519.PublicKey, mldsaKeys map[string]*mldsa.PublicKey, origins []string) (string, error)
}

func (tool RootTool) Run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet(tool.Command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	threshold := flags.Int("threshold", 0, tool.ThresholdUsage)
	outputPath := flags.String("out", "", "new output path; stdout when omitted")
	verify := flags.String("verify", "", tool.VerifyUsage)
	var keys repeatedFlag
	var origins repeatedFlag
	flags.Var(&keys, "key", tool.KeyUsage)
	if tool.OriginUsage != "" {
		flags.Var(&origins, "origin", tool.OriginUsage)
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("positional arguments are not accepted")
	}
	if strings.TrimSpace(*verify) != "" {
		if *threshold != 0 || len(keys) != 0 || len(origins) != 0 || strings.TrimSpace(*outputPath) != "" {
			return errors.New(tool.VerifyCombinedError)
		}
		return tool.Parse(strings.TrimSpace(*verify))
	}
	if *threshold == 0 || len(keys) == 0 || (tool.OriginUsage != "" && len(origins) == 0) {
		return errors.New(tool.RequiredError)
	}
	if *threshold < tool.MinThreshold {
		return fmt.Errorf("-threshold %d is below the minimum of %d%s", *threshold, tool.MinThreshold, tool.BelowMinimumSuffix)
	}
	publicKeys := make(map[string]ed25519.PublicKey, len(keys))
	mldsaKeys := make(map[string]*mldsa.PublicKey, len(keys))
	ids := make(map[string]struct{}, len(keys))
	for _, specification := range keys {
		keyID, path, err := parseFileSpecification(specification, "-key", "/path/to/key.pem")
		if err != nil {
			return err
		}
		edKey, mlKey, err := loadPublicKey(path)
		if err != nil {
			return fmt.Errorf("load public key %q: %w", keyID, err)
		}
		_, hasEd := publicKeys[keyID]
		_, hasML := mldsaKeys[keyID]
		if (edKey != nil && hasEd) || (mlKey != nil && hasML) {
			return fmt.Errorf("duplicate key id %q", keyID)
		}
		ids[keyID] = struct{}{}
		if edKey != nil {
			publicKeys[keyID] = edKey
		} else {
			mldsaKeys[keyID] = mlKey
		}
	}
	var encoded string
	var err error
	if len(mldsaKeys) == 0 {
		encoded, err = tool.Encode(*threshold, publicKeys, origins)
	} else {
		for keyID := range ids {
			if publicKeys[keyID] == nil || mldsaKeys[keyID] == nil {
				return fmt.Errorf("key id %q needs both an Ed25519 and an ML-DSA-65 public key in a hybrid root", keyID)
			}
		}
		encoded, err = tool.EncodeHybrid(*threshold, publicKeys, mldsaKeys, origins)
	}
	if err != nil {
		return fmt.Errorf("encode %s: %w", tool.RootNoun, err)
	}
	contents := []byte(encoded + "\n")
	if strings.TrimSpace(*outputPath) == "" {
		_, err = stdout.Write(contents)
		return err
	}
	if err := writeNewFile(*outputPath, contents, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", tool.RootNoun, err)
	}
	return nil
}
