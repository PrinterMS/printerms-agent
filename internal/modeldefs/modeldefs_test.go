package modeldefs_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
)

func TestVerifyAcceptsThresholdSignedBundleAndResolvesHighestPriorityRule(t *testing.T) {
	root, privateKeys := testTrustRoot(t, 2, 3)
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	bundle := testBundle(now, 1)
	bundle.Definitions = append(bundle.Definitions, modeldefs.Definition{
		ID: "kyocera-specific", Priority: 20, Manufacturer: "Kyocera", ModelPattern: `^TASKalfa 3253ci$`,
		CounterStrategy: "builtin:kyocera", TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
	})
	raw := signBundle(t, bundle, privateKeys, "key-1", "key-2")

	verified, err := modeldefs.Verify(raw, root, now)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	selection, matched, err := verified.Resolve(modeldefs.Identity{
		Manufacturer: "Kyocera", Model: "TASKalfa 3253ci", SysObjectID: "1.3.6.1.4.1.1347.41",
	})

	if err != nil || !matched {
		t.Fatalf("Resolve() = %+v, %t, %v", selection, matched, err)
	}
	if selection.DefinitionID != "kyocera-specific" || selection.CounterStrategy != "builtin:kyocera" {
		t.Fatalf("Resolve() selection = %+v", selection)
	}
	if selection.DefinitionVersion != "remote:test-v1:kyocera-specific" {
		t.Fatalf("DefinitionVersion = %q", selection.DefinitionVersion)
	}
}

func TestVerifyRejectsTamperingAndInsufficientThreshold(t *testing.T) {
	root, privateKeys := testTrustRoot(t, 2, 2)
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	bundle := testBundle(now, 1)
	oneSignature := signBundle(t, bundle, privateKeys, "key-1")
	tampered := tamperPayload(t, signBundle(t, bundle, privateKeys, "key-1", "key-2"))

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "one of two signatures", raw: oneSignature},
		{name: "payload changed after signing", raw: tampered},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := modeldefs.Verify(test.raw, root, now)

			if !errors.Is(err, modeldefs.ErrSignatureThreshold) {
				t.Fatalf("Verify() error = %v, want signature threshold failure", err)
			}
		})
	}
}

func TestEncodeTrustRootIsDeterministicAndSignProducesVerifiableEnvelope(t *testing.T) {
	publicOne, privateOne, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(key-1) error = %v", err)
	}
	publicTwo, privateTwo, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(key-2) error = %v", err)
	}
	keys := map[string]ed25519.PublicKey{"key-2": publicTwo, "key-1": publicOne}
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	payload, err := json.Marshal(testBundle(now, 1))
	if err != nil {
		t.Fatalf("Marshal(bundle) error = %v", err)
	}

	encodedOne, err := modeldefs.EncodeTrustRoot(2, keys)
	if err != nil {
		t.Fatalf("EncodeTrustRoot() error = %v", err)
	}
	encodedTwo, err := modeldefs.EncodeTrustRoot(2, keys)
	if err != nil {
		t.Fatalf("second EncodeTrustRoot() error = %v", err)
	}
	root, err := modeldefs.ParseTrustRoot(encodedOne)
	if err != nil {
		t.Fatalf("ParseTrustRoot() error = %v", err)
	}
	raw, err := modeldefs.Sign(payload, []modeldefs.PrivateSigner{
		{KeyID: "key-2", PrivateKey: privateTwo},
		{KeyID: "key-1", PrivateKey: privateOne},
	}, now, root)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	verified, err := modeldefs.Verify(raw, root, now)

	if encodedOne != encodedTwo {
		t.Fatal("EncodeTrustRoot() is not deterministic")
	}
	if err != nil {
		t.Fatalf("Verify(signed envelope) error = %v", err)
	}
	if verified.Bundle.Sequence != 1 {
		t.Fatalf("verified sequence = %d, want 1", verified.Bundle.Sequence)
	}
}

func TestSignRefusesAKeyOutsideTheTrustRoot(t *testing.T) {
	root, keys := testTrustRoot(t, 2, 2)
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	payload, err := json.Marshal(testBundle(now, 1))
	if err != nil {
		t.Fatalf("Marshal(bundle) error = %v", err)
	}

	_, unknownErr := modeldefs.Sign(payload, []modeldefs.PrivateSigner{
		{KeyID: "key-1", PrivateKey: keys["key-1"]},
		{KeyID: "key-9", PrivateKey: stranger},
	}, now, root)
	_, mismatchErr := modeldefs.Sign(payload, []modeldefs.PrivateSigner{
		{KeyID: "key-1", PrivateKey: keys["key-1"]},
		{KeyID: "key-2", PrivateKey: stranger},
	}, now, root)
	_, noRootErr := modeldefs.Sign(payload, []modeldefs.PrivateSigner{{KeyID: "key-1", PrivateKey: keys["key-1"]}}, now, modeldefs.TrustRoot{})

	for name, got := range map[string]error{"unknown id": unknownErr, "mismatched key": mismatchErr} {
		if got == nil || !strings.Contains(got.Error(), "is not present in the model definition trust root") {
			t.Errorf("Sign(%s) error = %v, want untrusted signer", name, got)
		}
	}
	if noRootErr == nil || !strings.Contains(noRootErr.Error(), "trust root is unavailable") {
		t.Errorf("Sign(zero root) error = %v, want unavailable root", noRootErr)
	}
}

func TestSignRejectsInvalidPayloadAndDuplicateSigner(t *testing.T) {
	root, keys := testTrustRoot(t, 2, 2)
	privateKey := keys["key-1"]
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	expiredPayload, err := json.Marshal(modeldefs.Bundle{
		SchemaVersion: modeldefs.BundleSchemaVersion,
		Sequence:      1,
		Version:       "expired-v1",
		IssuedAt:      now.Add(-2 * time.Hour).Format(time.RFC3339),
		ExpiresAt:     now.Add(-time.Hour).Format(time.RFC3339),
		Definitions:   []modeldefs.Definition{},
	})
	if err != nil {
		t.Fatalf("Marshal(expired bundle) error = %v", err)
	}
	validPayload, err := json.Marshal(testBundle(now, 1))
	if err != nil {
		t.Fatalf("Marshal(valid bundle) error = %v", err)
	}

	_, expiredErr := modeldefs.Sign(expiredPayload, []modeldefs.PrivateSigner{{KeyID: "key-1", PrivateKey: privateKey}}, now, root)
	_, duplicateErr := modeldefs.Sign(validPayload, []modeldefs.PrivateSigner{
		{KeyID: "key-1", PrivateKey: privateKey},
		{KeyID: "key-1", PrivateKey: privateKey},
	}, now, root)

	if !errors.Is(expiredErr, modeldefs.ErrExpired) {
		t.Fatalf("Sign(expired payload) error = %v, want ErrExpired", expiredErr)
	}
	if duplicateErr == nil || !strings.Contains(duplicateErr.Error(), "duplicate signer") {
		t.Fatalf("Sign(duplicate signer) error = %v", duplicateErr)
	}
}

func TestEncodeTrustRootRejectsAnUnreachableThreshold(t *testing.T) {
	keys := make(map[string]ed25519.PublicKey, 17)
	for index := 0; index < 17; index++ {
		publicKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(%d) error = %v", index, err)
		}
		keys[fmt.Sprintf("key-%02d", index)] = publicKey
	}

	_, err := modeldefs.EncodeTrustRoot(17, keys)

	if err == nil || !strings.Contains(err.Error(), "1-16 keys") {
		t.Fatalf("EncodeTrustRoot() error = %v, want key-count bound", err)
	}
}

func TestParseTrustRootRejectsSingleSignatureThreshold(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	raw, err := json.Marshal(map[string]any{
		"schema_version": modeldefs.RootSchemaVersion, "threshold": 1,
		"keys": []map[string]string{{"id": "key-1", "public_key_base64": base64.StdEncoding.EncodeToString(publicKey)}},
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	_, parseErr := modeldefs.ParseTrustRoot(base64.StdEncoding.EncodeToString(raw))
	_, encodeErr := modeldefs.EncodeTrustRoot(1, map[string]ed25519.PublicKey{"key-1": publicKey})

	if parseErr == nil || !strings.Contains(parseErr.Error(), "below the minimum of 2") {
		t.Fatalf("ParseTrustRoot(threshold 1) error = %v", parseErr)
	}
	if encodeErr == nil || !strings.Contains(encodeErr.Error(), "below the minimum of 2") {
		t.Fatalf("EncodeTrustRoot(threshold 1) error = %v", encodeErr)
	}
}

func TestParseTrustRootRejectsOnePublicKeyUnderTwoIDs(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	keys := map[string]ed25519.PublicKey{"key-1": publicKey, "key-2": append(ed25519.PublicKey(nil), publicKey...)}

	_, err = modeldefs.EncodeTrustRoot(2, keys)

	if err == nil || !strings.Contains(err.Error(), "share one public key") {
		t.Fatalf("EncodeTrustRoot(duplicate public key) error = %v", err)
	}
}

func TestVerifyAndAssembleRejectZeroValueRoot(t *testing.T) {
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	_, privateKeys := testTrustRoot(t, 2, 2)
	raw := signBundle(t, testBundle(now, 1), privateKeys, "key-1", "key-2")

	_, err := modeldefs.Verify(raw, modeldefs.TrustRoot{}, now)

	if err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("Verify(zero root) error = %v", err)
	}
}

func TestVerifyRejectsExpiredFutureAndOverlongBundles(t *testing.T) {
	root, privateKeys := testTrustRoot(t, 2, 2)
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name   string
		mutate func(*modeldefs.Bundle)
		want   string
	}{
		{name: "expired", mutate: func(bundle *modeldefs.Bundle) {
			bundle.IssuedAt = now.Add(-2 * time.Hour).Format(time.RFC3339)
			bundle.ExpiresAt = now.Add(-time.Hour).Format(time.RFC3339)
		}, want: "expired"},
		{name: "future issued", mutate: func(bundle *modeldefs.Bundle) {
			bundle.IssuedAt = now.Add(16 * time.Minute).Format(time.RFC3339)
			bundle.ExpiresAt = now.Add(time.Hour).Format(time.RFC3339)
		}, want: "future"},
		{name: "overlong lifetime", mutate: func(bundle *modeldefs.Bundle) {
			bundle.ExpiresAt = now.Add(91 * 24 * time.Hour).Format(time.RFC3339)
		}, want: "lifetime"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bundle := testBundle(now, 1)
			test.mutate(&bundle)

			_, err := modeldefs.Verify(signBundle(t, bundle, privateKeys, "key-1", "key-2"), root, now)

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Verify() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestResolveRejectsEqualPriorityAmbiguity(t *testing.T) {
	root, privateKeys := testTrustRoot(t, 2, 2)
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	bundle := testBundle(now, 1)
	bundle.Definitions = append(bundle.Definitions, modeldefs.Definition{
		ID: "second-rule", Priority: 10, Manufacturer: "Kyocera", ModelPattern: `TASKalfa`,
		CounterStrategy: "builtin:standard", TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
	})
	verified, err := modeldefs.Verify(signBundle(t, bundle, privateKeys, "key-1", "key-2"), root, now)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	_, matched, err := verified.Resolve(modeldefs.Identity{
		Manufacturer: "Kyocera", Model: "TASKalfa 3253ci", SysObjectID: "1.3.6.1.4.1.1347.41",
	})

	if err == nil || matched || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("Resolve() = matched %t, error %v", matched, err)
	}
}

func TestStorePersistsLastKnownGoodAndRejectsRollbackEquivocationAndFastForward(t *testing.T) {
	root, privateKeys := testTrustRoot(t, 2, 2)
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "model-definitions.json")
	store := modeldefs.NewStore(path, root, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	sequenceTwo := signBundle(t, testBundle(now, 2), privateKeys, "key-1", "key-2")
	if changed, err := store.Install(sequenceTwo); err != nil || !changed {
		t.Fatalf("Install(sequence 2) = %t, %v", changed, err)
	}
	originalDigest := store.Digest()

	rollbackChanged, rollbackErr := store.Install(signBundle(t, testBundle(now, 1), privateKeys, "key-1", "key-2"))
	equivocal := testBundle(now, 2)
	equivocal.Version = "different-v1"
	equivocationChanged, equivocationErr := store.Install(signBundle(t, equivocal, privateKeys, "key-1", "key-2"))
	fastForwardChanged, fastForwardErr := store.Install(signBundle(t, testBundle(now, 1003), privateKeys, "key-1", "key-2"))

	if rollbackChanged || !errors.Is(rollbackErr, modeldefs.ErrRollback) {
		t.Fatalf("rollback Install() = %t, %v", rollbackChanged, rollbackErr)
	}
	if equivocationChanged || !errors.Is(equivocationErr, modeldefs.ErrEquivocation) {
		t.Fatalf("equivocation Install() = %t, %v", equivocationChanged, equivocationErr)
	}
	if fastForwardChanged || !errors.Is(fastForwardErr, modeldefs.ErrSequenceJump) {
		t.Fatalf("fast-forward Install() = %t, %v", fastForwardChanged, fastForwardErr)
	}
	if store.Digest() != originalDigest {
		t.Fatal("failed updates replaced the last-known-good bundle")
	}
}

func TestStoreReloadsPersistedBundleAndFallsBackAfterExpiry(t *testing.T) {
	root, privateKeys := testTrustRoot(t, 2, 2)
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "model-definitions.json")
	store := modeldefs.NewStore(path, root, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if _, err := store.Install(signBundle(t, testBundle(now, 1), privateKeys, "key-1", "key-2")); err != nil {
		t.Fatalf("Install() error = %v", err)
	}
	reloaded := modeldefs.NewStore(path, root, func() time.Time { return now })
	if err := reloaded.Load(); err != nil {
		t.Fatalf("reloaded Load() error = %v", err)
	}

	identity := modeldefs.Identity{
		Manufacturer: "Kyocera", Model: "TASKalfa 3253ci", SysObjectID: "1.3.6.1.4.1.1347.41",
	}
	selection, matched, err := reloaded.Resolve(identity)
	now = now.Add(25 * time.Hour)
	_, matchedAfterExpiry, expiryErr := reloaded.Resolve(identity)

	if err != nil || !matched || selection.DefinitionID != "kyocera-family" {
		t.Fatalf("Resolve() = %+v, %t, %v", selection, matched, err)
	}
	if expiryErr != nil || matchedAfterExpiry || reloaded.Digest() != "" {
		t.Fatalf("expired Resolve() = matched %t, error %v, digest %q", matchedAfterExpiry, expiryErr, reloaded.Digest())
	}
	if err := atomicfile.ValidatePrivate(path); err != nil {
		t.Fatalf("bundle privacy: %v", err)
	}
}

func TestStoreRefusesInstallWhenRollbackStateIsCorrupt(t *testing.T) {
	root, privateKeys := testTrustRoot(t, 2, 2)
	now := time.Date(2026, 7, 14, 10, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "model-definitions.json")
	if err := os.WriteFile(path+".state", []byte(`{"sequence":99,"digest":"broken"}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	store := modeldefs.NewStore(path, root, func() time.Time { return now })

	loadErr := store.Load()
	changed, installErr := store.Install(signBundle(t, testBundle(now, 1), privateKeys, "key-1", "key-2"))

	if loadErr == nil {
		t.Fatal("Load() accepted corrupt rollback state")
	}
	if changed || installErr == nil || !strings.Contains(installErr.Error(), "must be loaded") {
		t.Fatalf("Install() = %t, %v; want fail closed", changed, installErr)
	}
}

func testTrustRoot(t *testing.T, threshold, count int) (modeldefs.TrustRoot, map[string]ed25519.PrivateKey) {
	t.Helper()
	publicKeys := make(map[string]ed25519.PublicKey, count)
	privateKeys := make(map[string]ed25519.PrivateKey, count)
	for index := 1; index <= count; index++ {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey() error = %v", err)
		}
		id := "key-" + string(rune('0'+index))
		publicKeys[id] = publicKey
		privateKeys[id] = privateKey
	}
	encoded, err := modeldefs.EncodeTrustRoot(threshold, publicKeys)
	if err != nil {
		t.Fatalf("EncodeTrustRoot() error = %v", err)
	}
	root, err := modeldefs.ParseTrustRoot(encoded)
	if err != nil {
		t.Fatalf("ParseTrustRoot() error = %v", err)
	}
	return root, privateKeys
}

func testBundle(now time.Time, sequence uint64) modeldefs.Bundle {
	return modeldefs.Bundle{
		SchemaVersion: modeldefs.BundleSchemaVersion,
		Sequence:      sequence,
		Version:       "test-v1",
		IssuedAt:      now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:     now.Add(24 * time.Hour).Format(time.RFC3339),
		Definitions: []modeldefs.Definition{{
			ID: "kyocera-family", Priority: 10, Manufacturer: "Kyocera", ModelPattern: `^TASKalfa`,
			SysObjectIDPrefix: "1.3.6.1.4.1.1347", CounterStrategy: "builtin:kyocera",
			TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
		}},
	}
}

func signBundle(t *testing.T, bundle modeldefs.Bundle, keys map[string]ed25519.PrivateKey, keyIDs ...string) []byte {
	t.Helper()
	payload, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("Marshal(bundle) error = %v", err)
	}
	envelope := modeldefs.Envelope{
		SchemaVersion: modeldefs.EnvelopeSchemaVersion,
		PayloadBase64: base64.StdEncoding.EncodeToString(payload),
	}
	for _, keyID := range keyIDs {
		signature := ed25519.Sign(keys[keyID], modeldefs.SignatureMessage(payload))
		envelope.Signatures = append(envelope.Signatures, modeldefs.Signature{
			KeyID: keyID, SignatureBase64: base64.StdEncoding.EncodeToString(signature),
		})
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("Marshal(envelope) error = %v", err)
	}
	return raw
}

func tamperPayload(t *testing.T, raw []byte) []byte {
	t.Helper()
	var envelope modeldefs.Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.PayloadBase64)
	if err != nil {
		t.Fatalf("DecodeString() error = %v", err)
	}
	payload[len(payload)-2] ^= 1
	envelope.PayloadBase64 = base64.StdEncoding.EncodeToString(payload)
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	return tampered
}
