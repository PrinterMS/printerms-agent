package agentupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestVerifyAcceptsThresholdSignedCompleteManifest(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	root, privateKeys := testRoot(t, 2, 3)
	payload := marshalManifest(t, validManifest(now, 4, "1.4.0"))
	raw := signForTest(t, payload, privateKeys, "update-1", "update-2")

	verified, err := Verify(raw, root, now)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if verified.Manifest.Version != "1.4.0" || len(verified.Manifest.Artifacts) != 5 {
		t.Fatalf("unexpected verified manifest: %+v", verified.Manifest)
	}
	artifact, found := verified.ArtifactFor("windows", "amd64")
	if !found || artifact.Platform != "windows_amd64" {
		t.Fatalf("ArtifactFor() = %+v, %v", artifact, found)
	}
	if verified.EnvelopeDigest == "" || verified.PayloadDigest == "" || verified.Expired(now) {
		t.Fatal("verified digests/expiry are invalid")
	}
}

func TestVerifyRejectsUntrustedOrInsufficientSignatures(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	root, privateKeys := testRoot(t, 2, 2)
	payload := marshalManifest(t, validManifest(now, 1, "1.0.0"))

	_, err := Verify(signForTest(t, payload, privateKeys, "update-1"), root, now)
	if !errors.Is(err, ErrSignatureThreshold) {
		t.Fatalf("Verify() error = %v, want ErrSignatureThreshold", err)
	}
	_, unrelatedPrivate, keyErr := ed25519.GenerateKey(rand.Reader)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	untrusted := map[string]ed25519.PrivateKey{"other-key": unrelatedPrivate}
	_, err = Verify(signForTest(t, payload, untrusted, "other-key"), root, now)
	if !errors.Is(err, ErrSignatureThreshold) {
		t.Fatalf("Verify(untrusted) error = %v, want ErrSignatureThreshold", err)
	}
}

func TestVerifyRejectsManifestSignedWithWrongDomain(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	root, privateKeys := testRoot(t, 2, 2)
	payload := marshalManifest(t, validManifest(now, 1, "1.0.0"))
	envelopeDocument := Envelope{SchemaVersion: 1, PayloadBase64: base64.StdEncoding.EncodeToString(payload)}
	for _, keyID := range []string{"update-1", "update-2"} {
		signature := ed25519.Sign(privateKeys[keyID], append([]byte("PrinterMS model definitions envelope v1\x00"), payload...))
		envelopeDocument.Signatures = append(envelopeDocument.Signatures, Signature{
			KeyID: keyID, SignatureBase64: base64.StdEncoding.EncodeToString(signature),
		})
	}
	envelope, err := json.Marshal(envelopeDocument)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(envelope, root, now); !errors.Is(err, ErrSignatureThreshold) {
		t.Fatalf("Verify() error = %v, want domain-separated signature rejection", err)
	}
}

func TestManifestValidationRejectsUnsafeInputs(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	root, privateKeys := testRoot(t, 2, 2)
	tests := []struct {
		name string
		edit func(*Manifest)
		want string
	}{
		{name: "zero sequence", edit: func(m *Manifest) { m.Sequence = 0 }, want: "sequence"},
		{name: "prefixed version", edit: func(m *Manifest) { m.Version = "v1.2.3" }, want: "canonical semantic"},
		{name: "noncanonical version", edit: func(m *Manifest) { m.Version = "1.2.3+build" }, want: "canonical semantic"},
		{name: "minimum newer", edit: func(m *Manifest) { m.MinimumSupportedVersion = "2.0.0" }, want: "exceeds"},
		{name: "future issued", edit: func(m *Manifest) { m.IssuedAt = now.Add(16 * time.Minute).Format(time.RFC3339) }, want: "future"},
		{name: "expired", edit: func(m *Manifest) {
			m.IssuedAt = now.Add(-2 * time.Hour).Format(time.RFC3339)
			m.ExpiresAt = now.Add(-time.Hour).Format(time.RFC3339)
		}, want: "expired"},
		{name: "long lifetime", edit: func(m *Manifest) { m.ExpiresAt = now.Add(31 * 24 * time.Hour).Format(time.RFC3339) }, want: "lifetime"},
		{name: "empty release note", edit: func(m *Manifest) { m.ReleaseNotes = []string{""} }, want: "release_notes"},
		{name: "multiline release note", edit: func(m *Manifest) { m.ReleaseNotes = []string{"Első sor\nmásodik sor"} }, want: "release_notes"},
		{name: "too many release notes", edit: func(m *Manifest) {
			m.ReleaseNotes = make([]string, maxReleaseNotes+1)
			for i := range m.ReleaseNotes {
				m.ReleaseNotes[i] = "Megjegyzés"
			}
		}, want: "release_notes"},
		{name: "missing platform", edit: func(m *Manifest) { m.Artifacts = m.Artifacts[:4] }, want: "exactly"},
		{name: "duplicate platform", edit: func(m *Manifest) { m.Artifacts[4].Platform = m.Artifacts[0].Platform }, want: "duplicate"},
		{name: "unknown platform", edit: func(m *Manifest) { m.Artifacts[0].Platform = "freebsd_amd64" }, want: "unsupported"},
		{name: "bad digest", edit: func(m *Manifest) { m.Artifacts[0].SHA256 = strings.Repeat("A", 64) }, want: "sha256"},
		{name: "empty size", edit: func(m *Manifest) { m.Artifacts[0].Size = 0 }, want: "size"},
		{name: "http URL", edit: func(m *Manifest) { m.Artifacts[0].URL = "http://updates.printerms.com/a" }, want: "HTTPS"},
		{name: "URL credentials", edit: func(m *Manifest) { m.Artifacts[0].URL = "https://user@updates.printerms.com/a" }, want: "credentials"},
		{name: "URL query", edit: func(m *Manifest) { m.Artifacts[0].URL += "?token=secret" }, want: "query"},
		{name: "untrusted origin", edit: func(m *Manifest) { m.Artifacts[0].URL = "https://evil.example/a" }, want: "not trusted"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manifest := validManifest(now, 1, "1.2.3")
			test.edit(&manifest)
			payload := marshalManifest(t, manifest)
			raw := signForTest(t, payload, privateKeys, "update-1", "update-2")
			_, err := Verify(raw, root, now)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Verify() error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestVerifyRejectsAmbiguousJSON(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	root, privateKeys := testRoot(t, 2, 2)
	payload := []byte(`{"schema_version":1,"schema_version":1,"sequence":1,"version":"1.0.0","minimum_supported_version":"1.0.0","issued_at":"2026-07-15T11:00:00Z","expires_at":"2026-07-16T11:00:00Z","artifacts":[]}`)
	raw := signForTest(t, payload, privateKeys, "update-1", "update-2")
	if _, err := Verify(raw, root, now); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("Verify() error = %v, want duplicate-field rejection", err)
	}

	valid := validManifest(now, 1, "1.0.0")
	plain := string(marshalManifest(t, valid))
	plain = strings.Replace(plain, `"sequence":1`, `"unexpected":true,"sequence":1`, 1)
	raw = signForTest(t, []byte(plain), privateKeys, "update-1", "update-2")
	if _, err := Verify(raw, root, now); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("Verify() error = %v, want unknown-field rejection", err)
	}
}

func TestTrustRootRejectsUnsafeOriginsAndDuplicateKeys(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{"update-1": publicKey, "update-2": secondKey}
	for _, origin := range []string{
		"http://updates.printerms.com", "https://updates.printerms.com/path",
		"https://updates.printerms.com?x=1", "https://updates.printerms.com:8443",
	} {
		if _, err := newTrustRoot(2, keys, []string{origin}); err == nil {
			t.Fatalf("newTrustRoot(%q) unexpectedly succeeded", origin)
		}
	}
	if _, err := newTrustRoot(2, keys, []string{"https://updates.printerms.com"}); err != nil {
		t.Fatalf("newTrustRoot() rejected a valid threshold-2 root: %v", err)
	}
	if _, err := newTrustRoot(3, keys, []string{"https://updates.printerms.com"}); err == nil {
		t.Fatal("newTrustRoot() accepted threshold above key count")
	}
}

func TestTrustRootRejectsOnePublicKeyUnderTwoIDs(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{"update-1": publicKey, "update-2": append(ed25519.PublicKey(nil), publicKey...)}
	origins := []string{"https://updates.printerms.com"}

	_, encodeErr := EncodeTrustRoot(2, keys, origins)
	_, parseErr := ParseTrustRoot(rawTrustRoot(t, 2, keys, origins))

	if encodeErr == nil || !strings.Contains(encodeErr.Error(), "share one public key") {
		t.Fatalf("EncodeTrustRoot(duplicate public key) error = %v", encodeErr)
	}
	if parseErr == nil || !strings.Contains(parseErr.Error(), "share one public key") {
		t.Fatalf("ParseTrustRoot(duplicate public key) error = %v", parseErr)
	}
}

func TestTrustRootRejectsThresholdBelowTwo(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	origins := []string{"https://updates.printerms.com"}
	oneKey := map[string]ed25519.PublicKey{"update-1": publicKey}
	twoKeys := map[string]ed25519.PublicKey{"update-1": publicKey, "update-2": secondKey}
	for _, test := range []struct {
		name      string
		threshold int
		keys      map[string]ed25519.PublicKey
		accepted  bool
	}{
		{name: "threshold 1 with one key", threshold: 1, keys: oneKey},
		{name: "threshold 1 with two keys", threshold: 1, keys: twoKeys},
		{name: "threshold 0", threshold: 0, keys: twoKeys},
		{name: "negative threshold", threshold: -1, keys: twoKeys},
		{name: "threshold 2 with two keys", threshold: 2, keys: twoKeys, accepted: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, newErr := newTrustRoot(test.threshold, test.keys, origins)
			if (newErr == nil) != test.accepted {
				t.Errorf("newTrustRoot() error = %v, accepted want %v", newErr, test.accepted)
			}
			encoded, encodeErr := EncodeTrustRoot(test.threshold, test.keys, origins)
			if (encodeErr == nil) != test.accepted {
				t.Errorf("EncodeTrustRoot() error = %v, accepted want %v", encodeErr, test.accepted)
			}
			parsed, parseErr := ParseTrustRoot(rawTrustRoot(t, test.threshold, test.keys, origins))
			if (parseErr == nil) != test.accepted {
				t.Errorf("ParseTrustRoot() error = %v, accepted want %v", parseErr, test.accepted)
			}
			if test.accepted {
				if encoded == "" || parsed.threshold != 2 {
					t.Fatalf("accepted root lost its threshold: %q, %d", encoded, parsed.threshold)
				}
			}
		})
	}
}

func TestSignAssembleAndVerifyRejectThresholdOneRoot(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	publicKeys := map[string]ed25519.PublicKey{}
	signKeys := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"update-1", "update-2"} {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publicKeys[id], signKeys[id] = publicKey, privateKey
	}
	origins := map[string]struct{}{"https://updates.printerms.com": {}}
	weak := TrustRoot{threshold: 1, keys: publicKeys, origins: origins}
	payload := marshalManifest(t, validManifest(now, 1, "1.0.0"))

	if _, err := Sign(payload, []PrivateSigner{
		{KeyID: "update-1", PrivateKey: signKeys["update-1"]},
		{KeyID: "update-2", PrivateKey: signKeys["update-2"]},
	}, now, weak); err == nil {
		t.Error("Sign() accepted a threshold-1 trust root")
	}
	signatures := make([]Signature, 0, 2)
	for _, id := range []string{"update-1", "update-2"} {
		signatures = append(signatures, Signature{
			KeyID:           id,
			SignatureBase64: base64.StdEncoding.EncodeToString(ed25519.Sign(signKeys[id], SignatureMessage(payload))),
		})
	}
	if _, err := Assemble(payload, signatures, now, weak); err == nil {
		t.Error("Assemble() accepted a threshold-1 trust root")
	}
	raw := signForTest(t, payload, signKeys, "update-1", "update-2")
	if _, err := Verify(raw, weak, now); err == nil {
		t.Error("Verify() accepted a threshold-1 trust root even with two valid signatures")
	}
	strong := TrustRoot{threshold: 2, keys: publicKeys, origins: origins}
	if _, err := Verify(raw, strong, now); err != nil {
		t.Fatalf("Verify() rejected a threshold-2 root with two valid signatures: %v", err)
	}
	if _, err := Sign(payload, []PrivateSigner{
		{KeyID: "update-1", PrivateKey: signKeys["update-1"]},
		{KeyID: "update-2", PrivateKey: signKeys["update-2"]},
	}, now, strong); err != nil {
		t.Fatalf("Sign() rejected a threshold-2 root: %v", err)
	}
	if _, err := Assemble(payload, signatures, now, strong); err != nil {
		t.Fatalf("Assemble() rejected a threshold-2 root: %v", err)
	}
	if _, err := ValidateManifest(payload, weak, now); err == nil {
		t.Error("ValidateManifest() accepted a threshold-1 trust root")
	}
	if _, err := ValidateManifest(payload, TrustRoot{}, now); err == nil {
		t.Error("ValidateManifest() accepted a zero-value trust root")
	}
	if _, err := ValidateManifest(payload, strong, now); err != nil {
		t.Fatalf("ValidateManifest() rejected a threshold-2 root: %v", err)
	}
	unreachable := TrustRoot{threshold: 3, keys: publicKeys, origins: origins}
	if _, err := Verify(raw, unreachable, now); err == nil {
		t.Error("Verify() accepted a root whose threshold exceeds its key count")
	}
}

func rawTrustRoot(t *testing.T, threshold int, keys map[string]ed25519.PublicKey, origins []string) string {
	t.Helper()
	document := encodedTrustRoot{SchemaVersion: RootSchemaVersion, Threshold: threshold, AllowedOrigins: origins}
	ids := make([]string, 0, len(keys))
	for id := range keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		document.Keys = append(document.Keys, encodedRootKey{ID: id, PublicKeyBase64: base64.StdEncoding.EncodeToString(keys[id])})
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestIsNewerVersionNeverTreatsEqualOlderOrMalformedAsUpgrade(t *testing.T) {
	for _, test := range []struct {
		current string
		target  string
		newer   bool
		invalid bool
	}{
		{current: "1.2.3", target: "1.2.4", newer: true},
		{current: "1.2.3-rc.1", target: "1.2.3", newer: true},
		{current: "1.2.3", target: "1.2.3"},
		{current: "1.2.3", target: "1.2.2"},
		{current: "dev", target: "1.2.3", invalid: true},
		{current: "1.2.3", target: "v1.2.4", invalid: true},
	} {
		newer, err := IsNewerVersion(test.current, test.target)
		if (err != nil) != test.invalid || newer != test.newer {
			t.Fatalf("IsNewerVersion(%q, %q) = %v, %v", test.current, test.target, newer, err)
		}
	}
}

func testRoot(t *testing.T, threshold, count int) (TrustRoot, map[string]ed25519.PrivateKey) {
	t.Helper()
	publicKeys := make(map[string]ed25519.PublicKey, count)
	privateKeys := make(map[string]ed25519.PrivateKey, count)
	for index := 1; index <= count; index++ {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keyID := "update-" + string(rune('0'+index))
		publicKeys[keyID] = publicKey
		privateKeys[keyID] = privateKey
	}
	root, err := newTrustRoot(threshold, publicKeys, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	return root, privateKeys
}

func validManifest(now time.Time, sequence uint64, version string) Manifest {
	platforms := []string{"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"}
	artifacts := make([]Artifact, 0, len(platforms))
	for index, platform := range platforms {
		artifacts = append(artifacts, Artifact{
			Platform: platform,
			URL:      "https://updates.printerms.com/releases/" + version + "/" + platform + "/printerms-agent",
			SHA256:   strings.Repeat(string(rune('a'+index)), 64),
			Size:     int64(10_000_000 + index),
		})
	}
	return Manifest{
		SchemaVersion: 1, Sequence: sequence, Version: version, MinimumSupportedVersion: "0.1.0",
		IssuedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
		Artifacts: artifacts,
	}
}

func marshalManifest(t *testing.T, manifest Manifest) []byte {
	t.Helper()
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signForTest(t *testing.T, payload []byte, privateKeys map[string]ed25519.PrivateKey, keyIDs ...string) []byte {
	t.Helper()
	envelope := Envelope{SchemaVersion: 1, PayloadBase64: base64.StdEncoding.EncodeToString(payload)}
	for _, keyID := range keyIDs {
		signature := ed25519.Sign(privateKeys[keyID], SignatureMessage(payload))
		envelope.Signatures = append(envelope.Signatures, Signature{
			KeyID: keyID, SignatureBase64: base64.StdEncoding.EncodeToString(signature),
		})
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newTrustRoot(threshold int, keys map[string]ed25519.PublicKey, allowedOrigins []string) (TrustRoot, error) {
	encoded, err := EncodeTrustRoot(threshold, keys, allowedOrigins)
	if err != nil {
		return TrustRoot{}, err
	}
	return ParseTrustRoot(encoded)
}
