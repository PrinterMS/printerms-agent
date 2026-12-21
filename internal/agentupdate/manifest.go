package agentupdate

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/PrinterMS/printerms-agent/internal/signedenvelope"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	EnvelopeSchemaVersion = 1
	ManifestSchemaVersion = 1
	RootSchemaVersion     = 1
	MaxEnvelopeBytes      = 256 << 10
	maxPayloadBytes       = 192 << 10
	maxOrigins            = 16
	maxManifestLifetime   = 30 * 24 * time.Hour
	maxClockSkew          = 15 * time.Minute
	maxSequenceAdvance    = 1000
	MaxArtifactBytes      = 256 << 20
	maxReleaseNotes       = 12
	maxReleaseNoteBytes   = 240
	// ADR-0095
	MinTrustRootThreshold = 2
)

const signatureContext = "PrinterMS agent update manifest v1\x00"

var (
	ErrExpired            = errors.New("agent update manifest expired")
	ErrSignatureThreshold = errors.New("agent update signature threshold not met")
	ErrRollback           = errors.New("agent update manifest rollback rejected")
	ErrEquivocation       = errors.New("agent update sequence reused with different content")
	ErrSequenceJump       = errors.New("agent update sequence jump rejected")

	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var supportedPlatforms = map[string]struct{}{
	"darwin_amd64":  {},
	"darwin_arm64":  {},
	"linux_amd64":   {},
	"linux_arm64":   {},
	"windows_amd64": {},
}

type Envelope = signedenvelope.Envelope

type Signature = signedenvelope.Signature

type Manifest struct {
	SchemaVersion           int        `json:"schema_version"`
	Sequence                uint64     `json:"sequence"`
	Version                 string     `json:"version"`
	MinimumSupportedVersion string     `json:"minimum_supported_version"`
	IssuedAt                string     `json:"issued_at"`
	ExpiresAt               string     `json:"expires_at"`
	ReleaseNotes            []string   `json:"release_notes,omitempty"`
	Artifacts               []Artifact `json:"artifacts"`
}

type Artifact struct {
	Platform string `json:"platform"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

type TrustRoot struct {
	threshold int
	keys      map[string]ed25519.PublicKey
	mldsa     map[string]*mldsa.PublicKey
	origins   map[string]struct{}
}

type encodedTrustRoot struct {
	SchemaVersion  int              `json:"schema_version"`
	Threshold      int              `json:"threshold"`
	Keys           []encodedRootKey `json:"keys"`
	AllowedOrigins []string         `json:"allowed_origins"`
}

type encodedHybridTrustRoot struct {
	SchemaVersion  int                               `json:"schema_version"`
	Threshold      int                               `json:"threshold"`
	Keys           []signedenvelope.EncodedHybridKey `json:"keys"`
	AllowedOrigins []string                          `json:"allowed_origins"`
}

type encodedRootKey = signedenvelope.EncodedKey

var envelopeConfig = signedenvelope.Config{
	Context:               signatureContext,
	MaxEnvelopeBytes:      MaxEnvelopeBytes,
	MaxPayloadBytes:       maxPayloadBytes,
	EnvelopeDepth:         12,
	RootName:              "agent update",
	SignerRootName:        "update",
	EnvelopeName:          "agent update",
	AssembledName:         "update",
	OversizedName:         "signed update envelope",
	ErrSignatureThreshold: ErrSignatureThreshold,
}

type Verified struct {
	Manifest       Manifest
	EnvelopeDigest string
	PayloadDigest  string
	IssuedAt       time.Time
	expiresAt      time.Time
}

func ParseTrustRoot(encoded string) (TrustRoot, error) {
	if strings.TrimSpace(encoded) == "" {
		return TrustRoot{}, errors.New("agent update trust root is empty")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return TrustRoot{}, fmt.Errorf("decode update trust root base64: %w", err)
	}
	schemaVersion, err := signedenvelope.PeekSchemaVersion(raw, 64<<10)
	if err != nil {
		return TrustRoot{}, fmt.Errorf("decode update trust root: %w", err)
	}
	var root signedenvelope.Root
	var allowedOrigins []string
	switch schemaVersion {
	case RootSchemaVersion:
		var document encodedTrustRoot
		if err := strictjson.Decode(raw, &document, 64<<10, 8); err != nil {
			return TrustRoot{}, fmt.Errorf("decode update trust root: %w", err)
		}
		root, err = signedenvelope.NewRoot(document.Threshold, document.Keys)
		allowedOrigins = document.AllowedOrigins
	case signedenvelope.RootSchemaVersionHybrid:
		var document encodedHybridTrustRoot
		if err := strictjson.Decode(raw, &document, 64<<10, 8); err != nil {
			return TrustRoot{}, fmt.Errorf("decode update trust root: %w", err)
		}
		root, err = signedenvelope.NewHybridRoot(document.Threshold, document.Keys)
		allowedOrigins = document.AllowedOrigins
	default:
		return TrustRoot{}, fmt.Errorf("trust root schema_version = %d, want %d or %d",
			schemaVersion, RootSchemaVersion, signedenvelope.RootSchemaVersionHybrid)
	}
	if err != nil {
		return TrustRoot{}, err
	}
	origins, err := parseAllowedOrigins(allowedOrigins)
	if err != nil {
		return TrustRoot{}, err
	}
	return TrustRoot{threshold: root.Threshold, keys: root.Keys, mldsa: root.MLDSA, origins: origins}, nil
}

func parseAllowedOrigins(allowedOrigins []string) (map[string]struct{}, error) {
	if len(allowedOrigins) == 0 || len(allowedOrigins) > maxOrigins {
		return nil, fmt.Errorf("trust root must contain 1-%d allowed origins", maxOrigins)
	}
	origins := make(map[string]struct{}, len(allowedOrigins))
	for i, rawOrigin := range allowedOrigins {
		origin, originErr := normalizeOrigin(rawOrigin)
		if originErr != nil || origin != rawOrigin {
			return nil, fmt.Errorf("trust root allowed_origins[%d] is not a canonical HTTPS origin", i)
		}
		if _, exists := origins[origin]; exists {
			return nil, fmt.Errorf("trust root contains duplicate allowed origin %q", origin)
		}
		origins[origin] = struct{}{}
	}
	return origins, nil
}

func (root TrustRoot) envelopeRoot() signedenvelope.Root {
	return signedenvelope.Root{Threshold: root.threshold, Keys: root.keys, MLDSA: root.mldsa}
}

// ADR-0095
func (root TrustRoot) Hybrid() bool { return len(root.mldsa) != 0 }

// ADR-0095
func (root TrustRoot) ManifestPath(path string) string {
	if !root.Hybrid() {
		return path
	}
	return strings.TrimSuffix(path, ".json") + ".v2.json"
}

// ADR-0095
func MLDSAMu(payload []byte, root TrustRoot) map[string][]byte {
	mus := make(map[string][]byte, len(root.mldsa))
	for id, key := range root.mldsa {
		mus[id] = envelopeConfig.MLDSAMu(payload, key)
	}
	return mus
}

// ADR-0095
func (root TrustRoot) usable() error {
	if len(root.keys) == 0 || len(root.origins) == 0 {
		return errors.New("agent update trust root is unavailable")
	}
	return envelopeConfig.Usable(root.envelopeRoot())
}

func EncodeHybridTrustRoot(threshold int, keys map[string]ed25519.PublicKey, mldsaKeys map[string]*mldsa.PublicKey, allowedOrigins []string) (string, error) {
	return encodeTrustRootDocument(encodedHybridTrustRoot{
		SchemaVersion: signedenvelope.RootSchemaVersionHybrid, Threshold: threshold,
		Keys:           signedenvelope.EncodeHybridKeys(signedenvelope.Root{Keys: keys, MLDSA: mldsaKeys}),
		AllowedOrigins: sortedCopy(allowedOrigins),
	})
}

func EncodeTrustRoot(threshold int, keys map[string]ed25519.PublicKey, allowedOrigins []string) (string, error) {
	return encodeTrustRootDocument(encodedTrustRoot{
		SchemaVersion: RootSchemaVersion, Threshold: threshold,
		Keys: signedenvelope.EncodeKeys(keys), AllowedOrigins: sortedCopy(allowedOrigins),
	})
}

func encodeTrustRootDocument(document any) (string, error) {
	raw, err := json.Marshal(document)
	if err != nil {
		return "", err
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	if _, err := ParseTrustRoot(encoded); err != nil {
		return "", err
	}
	return encoded, nil
}

func sortedCopy(values []string) []string {
	sorted := append([]string(nil), values...)
	sort.Strings(sorted)
	return sorted
}

// ADR-0095
func SignatureMessage(payload []byte) []byte {
	return envelopeConfig.Message(payload)
}

type PrivateSigner = signedenvelope.PrivateSigner

func Sign(payload []byte, signers []PrivateSigner, now time.Time, root TrustRoot) ([]byte, error) {
	if err := root.usable(); err != nil {
		return nil, err
	}
	if _, _, err := parseManifest(payload, root, now.UTC()); err != nil {
		return nil, err
	}
	signatures, err := envelopeConfig.SignWith(payload, signers, root.envelopeRoot())
	if err != nil {
		return nil, err
	}
	return Assemble(payload, signatures, now, root)
}

func Assemble(payload []byte, signatures []Signature, now time.Time, root TrustRoot) ([]byte, error) {
	if err := root.usable(); err != nil {
		return nil, err
	}
	if _, _, err := parseManifest(payload, root, now.UTC()); err != nil {
		return nil, err
	}
	raw, err := envelopeConfig.Marshal(payload, signatures, root.envelopeRoot())
	if err != nil {
		return nil, err
	}
	if _, err := Verify(raw, root, now.UTC()); err != nil {
		return nil, envelopeConfig.AssembledError(err)
	}
	return raw, nil
}

func Verify(raw []byte, root TrustRoot, now time.Time) (*Verified, error) {
	if err := root.usable(); err != nil {
		return nil, err
	}
	payload, err := envelopeConfig.Open(raw, root.envelopeRoot())
	if err != nil {
		return nil, err
	}
	manifest, expiresAt, err := parseManifest(payload, root, now.UTC())
	if err != nil {
		return nil, err
	}
	issuedAt, err := time.Parse(time.RFC3339, manifest.IssuedAt)
	if err != nil {
		return nil, errors.New("manifest issued_at must be RFC3339")
	}
	envelopeDigest, payloadDigest := signedenvelope.Digests(raw, payload)
	return &Verified{
		Manifest: manifest, EnvelopeDigest: envelopeDigest,
		PayloadDigest: payloadDigest, IssuedAt: issuedAt.UTC(), expiresAt: expiresAt,
	}, nil
}

func parseManifest(payload []byte, root TrustRoot, now time.Time) (Manifest, time.Time, error) {
	var manifest Manifest
	if err := strictjson.Decode(payload, &manifest, maxPayloadBytes, 12); err != nil {
		return Manifest{}, time.Time{}, fmt.Errorf("decode agent update manifest: %w", err)
	}
	if manifest.SchemaVersion != ManifestSchemaVersion {
		return Manifest{}, time.Time{}, fmt.Errorf("manifest schema_version = %d, want %d", manifest.SchemaVersion, ManifestSchemaVersion)
	}
	if manifest.Sequence == 0 {
		return Manifest{}, time.Time{}, errors.New("manifest sequence must be positive")
	}
	if !isCanonicalVersion(manifest.Version) {
		return Manifest{}, time.Time{}, errors.New("manifest version must be canonical semantic version without a v prefix")
	}
	if !isCanonicalVersion(manifest.MinimumSupportedVersion) {
		return Manifest{}, time.Time{}, errors.New("manifest minimum_supported_version must be canonical semantic version without a v prefix")
	}
	if semver.Compare("v"+manifest.MinimumSupportedVersion, "v"+manifest.Version) > 0 {
		return Manifest{}, time.Time{}, errors.New("manifest minimum_supported_version exceeds version")
	}
	issuedAt, err := time.Parse(time.RFC3339, manifest.IssuedAt)
	if err != nil {
		return Manifest{}, time.Time{}, errors.New("manifest issued_at must be RFC3339")
	}
	expiresAt, err := time.Parse(time.RFC3339, manifest.ExpiresAt)
	if err != nil {
		return Manifest{}, time.Time{}, errors.New("manifest expires_at must be RFC3339")
	}
	if issuedAt.After(now.Add(maxClockSkew)) {
		return Manifest{}, time.Time{}, errors.New("manifest issued_at is too far in the future")
	}
	if !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > maxManifestLifetime {
		return Manifest{}, time.Time{}, fmt.Errorf("manifest lifetime must be positive and at most %s", maxManifestLifetime)
	}
	if !expiresAt.After(now) {
		return Manifest{}, time.Time{}, ErrExpired
	}
	if len(manifest.ReleaseNotes) > maxReleaseNotes {
		return Manifest{}, time.Time{}, fmt.Errorf("manifest release_notes must contain at most %d entries", maxReleaseNotes)
	}
	for i, note := range manifest.ReleaseNotes {
		if strings.TrimSpace(note) != note || note == "" || len(note) > maxReleaseNoteBytes || strings.ContainsAny(note, "\r\n") {
			return Manifest{}, time.Time{}, fmt.Errorf("manifest release_notes[%d] must be trimmed, single-line, and 1-%d bytes", i, maxReleaseNoteBytes)
		}
	}
	if len(manifest.Artifacts) != len(supportedPlatforms) {
		return Manifest{}, time.Time{}, fmt.Errorf("manifest must contain exactly %d supported platform artifacts", len(supportedPlatforms))
	}
	seen := make(map[string]struct{}, len(manifest.Artifacts))
	for i, artifact := range manifest.Artifacts {
		if _, supported := supportedPlatforms[artifact.Platform]; !supported {
			return Manifest{}, time.Time{}, fmt.Errorf("artifacts[%d] has unsupported platform %q", i, artifact.Platform)
		}
		if _, exists := seen[artifact.Platform]; exists {
			return Manifest{}, time.Time{}, fmt.Errorf("manifest contains duplicate platform %q", artifact.Platform)
		}
		seen[artifact.Platform] = struct{}{}
		if !digestPattern.MatchString(artifact.SHA256) {
			return Manifest{}, time.Time{}, fmt.Errorf("artifacts[%d] has invalid sha256", i)
		}
		if artifact.Size < 1 || artifact.Size > MaxArtifactBytes {
			return Manifest{}, time.Time{}, fmt.Errorf("artifacts[%d] size is outside 1..%d", i, MaxArtifactBytes)
		}
		origin, originErr := artifactOrigin(artifact.URL)
		if originErr != nil {
			return Manifest{}, time.Time{}, fmt.Errorf("artifacts[%d] has invalid URL: %w", i, originErr)
		}
		if _, allowed := root.origins[origin]; !allowed {
			return Manifest{}, time.Time{}, fmt.Errorf("artifacts[%d] origin %q is not trusted", i, origin)
		}
	}
	for platform := range supportedPlatforms {
		if _, exists := seen[platform]; !exists {
			return Manifest{}, time.Time{}, fmt.Errorf("manifest is missing platform %q", platform)
		}
	}
	return manifest, expiresAt.UTC(), nil
}

func isCanonicalVersion(value string) bool {
	return value != "" && !strings.HasPrefix(value, "v") && semver.IsValid("v"+value) &&
		strings.TrimPrefix(semver.Canonical("v"+value), "v") == value
}

// ADR-0095
func IsNewerVersion(currentVersion, targetVersion string) (bool, error) {
	if !isCanonicalVersion(currentVersion) {
		return false, fmt.Errorf("current agent version %q is not canonical semantic version", currentVersion)
	}
	if !isCanonicalVersion(targetVersion) {
		return false, fmt.Errorf("target agent version %q is not canonical semantic version", targetVersion)
	}
	return semver.Compare("v"+targetVersion, "v"+currentVersion) > 0, nil
}

func ValidateManifest(payload []byte, root TrustRoot, now time.Time) (Manifest, error) {
	if err := root.usable(); err != nil {
		return Manifest{}, err
	}
	manifest, _, err := parseManifest(payload, root, now.UTC())
	return manifest, err
}

func artifactOrigin(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", errors.New("want an absolute HTTPS URL without credentials or fragment")
	}
	if parsed.RawQuery != "" {
		return "", errors.New("query strings are not permitted")
	}
	if parsed.Path == "" || parsed.Path == "/" || !strings.HasPrefix(parsed.Path, "/") {
		return "", errors.New("artifact URL requires an absolute non-root path")
	}
	if parsed.RawPath != "" || strings.Contains(parsed.Path, "\\") {
		return "", errors.New("artifact URL path is not canonical")
	}
	return normalizeOrigin(parsed.Scheme + "://" + parsed.Host)
}

func normalizeOrigin(rawOrigin string) (string, error) {
	parsed, err := url.Parse(rawOrigin)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return "", errors.New("origin must use HTTPS and contain a host")
	}
	if parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("origin must not contain a path, query, or fragment")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" || strings.TrimSuffix(host, ".") != host {
		return "", errors.New("origin host is invalid")
	}
	port := parsed.Port()
	if port != "" && port != "443" {
		return "", errors.New("origin may only use the default HTTPS port")
	}
	return "https://" + host, nil
}

func (verified *Verified) ArtifactFor(goos, goarch string) (Artifact, bool) {
	platform := goos + "_" + goarch
	for _, artifact := range verified.Manifest.Artifacts {
		if artifact.Platform == platform {
			return artifact, true
		}
	}
	return Artifact{}, false
}

func (verified *Verified) Expired(now time.Time) bool {
	return verified == nil || !verified.expiresAt.After(now.UTC())
}
