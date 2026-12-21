package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

const maxTrustRootBytes = 64 << 10

type verificationReport struct {
	Version          string                 `json:"version"`
	Sequence         uint64                 `json:"sequence"`
	ExpiresAt        string                 `json:"expires_at"`
	EnvelopeSHA256   string                 `json:"envelope_sha256"`
	PayloadSHA256    string                 `json:"payload_sha256"`
	MinimumSupported string                 `json:"minimum_supported_version"`
	Artifacts        []agentupdate.Artifact `json:"artifacts"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, time.Now); err != nil {
		fmt.Fprintln(os.Stderr, "printerms-update-verify:", err)
		os.Exit(1)
	}
}

func run(arguments []string, stdout, stderr io.Writer, now func() time.Time) error {
	flags := flag.NewFlagSet("printerms-update-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	envelopePath := flags.String("envelope", "", "completed signed update-envelope path")
	trustRootPath := flags.String("trust-root", "", "base64 update trust-root file")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() != 0 || strings.TrimSpace(*envelopePath) == "" || strings.TrimSpace(*trustRootPath) == "" {
		return errors.New("-envelope and -trust-root are required; positional arguments are rejected")
	}
	rootRaw, err := readBoundedRegular(*trustRootPath, maxTrustRootBytes)
	if err != nil {
		return fmt.Errorf("read trust root: %w", err)
	}
	root, err := agentupdate.ParseTrustRoot(strings.TrimSpace(string(rootRaw)))
	if err != nil {
		return fmt.Errorf("parse trust root: %w", err)
	}
	envelope, err := readBoundedRegular(*envelopePath, agentupdate.MaxEnvelopeBytes)
	if err != nil {
		return fmt.Errorf("read update envelope: %w", err)
	}
	verified, err := agentupdate.Verify(envelope, root, now().UTC())
	if err != nil {
		return fmt.Errorf("verify update envelope: %w", err)
	}
	report := verificationReport{
		Version: verified.Manifest.Version, Sequence: verified.Manifest.Sequence,
		ExpiresAt: verified.Manifest.ExpiresAt, EnvelopeSHA256: verified.EnvelopeDigest,
		PayloadSHA256: verified.PayloadDigest, MinimumSupported: verified.Manifest.MinimumSupportedVersion,
		Artifacts: append([]agentupdate.Artifact(nil), verified.Manifest.Artifacts...),
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return fmt.Errorf("write verification report: %w", err)
	}
	return nil
}

func readBoundedRegular(path string, maximum int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > maximum {
		return nil, errors.New("path is not a bounded real regular file")
	}
	file, err := os.Open(path) //nolint:gosec // operator-supplied offline artifact path
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, maximum+1))
}
