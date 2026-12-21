package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

const maxTrustRootBytes = 64 << 10

var artifactNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,180}$`)

type repeatedFlag []string

func (values *repeatedFlag) String() string { return strings.Join(*values, ",") }
func (values *repeatedFlag) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "printerms-update-manifest:", err)
		os.Exit(1)
	}
}

func run(arguments []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("printerms-update-manifest", flag.ContinueOnError)
	flags.SetOutput(stderr)
	sequence := flags.Uint64("sequence", 0, "strictly increasing update-manifest sequence")
	version := flags.String("version", "", "canonical target version without v prefix")
	minimum := flags.String("minimum-supported-version", "", "oldest supported source version")
	issuedAtText := flags.String("issued-at", "", "canonical UTC RFC3339 issuance time")
	expiresAtText := flags.String("expires-at", "", "canonical UTC RFC3339 expiry time")
	baseURL := flags.String("base-url", "", "HTTPS directory containing the raw update binaries")
	trustRootPath := flags.String("trust-root", "", "base64 update trust-root file")
	outputPath := flags.String("out", "", "new unsigned-manifest output path")
	var artifacts repeatedFlag
	var releaseNotes repeatedFlag
	flags.Var(&artifacts, "artifact", "platform=/path/to/raw-binary (repeat exactly five times)")
	flags.Var(&releaseNotes, "note", "short user-facing release note (repeat up to twelve times)")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() != 0 || *sequence == 0 || strings.TrimSpace(*version) == "" || strings.TrimSpace(*minimum) == "" ||
		strings.TrimSpace(*issuedAtText) == "" || strings.TrimSpace(*expiresAtText) == "" || strings.TrimSpace(*baseURL) == "" ||
		strings.TrimSpace(*trustRootPath) == "" || strings.TrimSpace(*outputPath) == "" || len(releaseNotes) == 0 {
		return errors.New("all named flags and at least one note are required, positional arguments are rejected, and sequence must be positive")
	}
	issuedAt, err := canonicalUTC(*issuedAtText)
	if err != nil {
		return fmt.Errorf("issued-at: %w", err)
	}
	if _, err := canonicalUTC(*expiresAtText); err != nil {
		return fmt.Errorf("expires-at: %w", err)
	}
	canonicalBaseURL, err := validateBaseURL(*baseURL)
	if err != nil {
		return err
	}
	rootRaw, err := readBoundedRegular(*trustRootPath, maxTrustRootBytes)
	if err != nil {
		return fmt.Errorf("read trust root: %w", err)
	}
	root, err := agentupdate.ParseTrustRoot(strings.TrimSpace(string(rootRaw)))
	if err != nil {
		return fmt.Errorf("parse trust root: %w", err)
	}
	manifestArtifacts, err := buildArtifacts(artifacts, canonicalBaseURL)
	if err != nil {
		return err
	}
	manifest := agentupdate.Manifest{
		SchemaVersion: agentupdate.ManifestSchemaVersion, Sequence: *sequence,
		Version: strings.TrimSpace(*version), MinimumSupportedVersion: strings.TrimSpace(*minimum),
		IssuedAt: *issuedAtText, ExpiresAt: *expiresAtText, ReleaseNotes: releaseNotes, Artifacts: manifestArtifacts,
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	if _, err := agentupdate.ValidateManifest(payload, root, issuedAt); err != nil {
		return fmt.Errorf("validate unsigned manifest: %w", err)
	}
	payload = append(payload, '\n')
	if err := writeNewFile(*outputPath, payload); err != nil {
		return fmt.Errorf("write unsigned manifest: %w", err)
	}
	return nil
}

func buildArtifacts(specifications []string, baseURL string) ([]agentupdate.Artifact, error) {
	wanted := map[string]struct{}{
		"darwin_amd64": {}, "darwin_arm64": {}, "linux_amd64": {}, "linux_arm64": {}, "windows_amd64": {},
	}
	if len(specifications) != len(wanted) {
		return nil, fmt.Errorf("exactly %d platform artifacts are required", len(wanted))
	}
	byPlatform := make(map[string]agentupdate.Artifact, len(wanted))
	for _, specification := range specifications {
		platform, path, found := strings.Cut(specification, "=")
		platform, path = strings.TrimSpace(platform), strings.TrimSpace(path)
		if !found || path == "" {
			return nil, fmt.Errorf("invalid artifact %q; want platform=/absolute/path", specification)
		}
		if _, exists := wanted[platform]; !exists {
			return nil, fmt.Errorf("unsupported artifact platform %q", platform)
		}
		if _, duplicate := byPlatform[platform]; duplicate {
			return nil, fmt.Errorf("duplicate artifact platform %q", platform)
		}
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("artifact path for %s must be absolute", platform)
		}
		name := filepath.Base(filepath.Clean(path))
		if !artifactNamePattern.MatchString(name) {
			return nil, fmt.Errorf("artifact filename for %s is not URL-safe", platform)
		}
		digest, size, err := hashArtifact(path)
		if err != nil {
			return nil, fmt.Errorf("hash %s artifact: %w", platform, err)
		}
		byPlatform[platform] = agentupdate.Artifact{
			Platform: platform, URL: baseURL + "/" + name, SHA256: digest, Size: size,
		}
	}
	result := make([]agentupdate.Artifact, 0, len(wanted))
	for _, platform := range slices.Sorted(maps.Keys(wanted)) {
		result = append(result, byPlatform[platform])
	}
	return result, nil
}

func hashArtifact(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > agentupdate.MaxArtifactBytes {
		return "", 0, fmt.Errorf("want a real regular file of 1-%d bytes", agentupdate.MaxArtifactBytes)
	}
	file, err := os.Open(path) //nolint:gosec // operator-supplied offline artifact path
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	read, err := io.Copy(hash, io.LimitReader(file, agentupdate.MaxArtifactBytes+1))
	if err != nil || read != info.Size() {
		return "", 0, errors.New("artifact changed or failed while hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), read, nil
}

func canonicalUTC(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil || parsed.Location() != time.UTC || parsed.Format(time.RFC3339) != value {
		return time.Time{}, errors.New("want canonical UTC RFC3339 such as 2026-07-15T12:00:00Z")
	}
	return parsed, nil
}

func validateBaseURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawPath != "" {
		return "", errors.New("base-url must be an absolute canonical HTTPS URL without credentials, query, or fragment")
	}
	if strings.Contains(parsed.Path, "\\") || strings.HasSuffix(parsed.Path, "/") {
		return "", errors.New("base-url path must be canonical and must not end in a slash")
	}
	return value, nil
}

func readBoundedRegular(path string, maximum int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > maximum {
		return nil, errors.New("path is not a bounded real regular file")
	}
	file, err := os.Open(path) //nolint:gosec // operator-supplied offline trust-root path
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, maximum+1))
}

func writeNewFile(path string, contents []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(contents); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	complete = true
	return nil
}
