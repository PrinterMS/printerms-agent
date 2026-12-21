package signedenvelope

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

var errTestThreshold = errors.New("test threshold not met")

var testConfig = Config{
	Context: "PrinterMS test envelope v1\x00", MaxEnvelopeBytes: 1 << 20, MaxPayloadBytes: 1 << 19,
	EnvelopeDepth: 8, RootName: "test", SignerRootName: "test", EnvelopeName: "test",
	AssembledName: "test", OversizedName: "test envelope", ErrSignatureThreshold: errTestThreshold,
}

type hybridTestKey struct {
	id string
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

func newHybridTestKey(t *testing.T, id string) hybridTestKey {
	t.Helper()
	_, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return hybridTestKey{id: id, ed: edKey, ml: mlKey}
}

func (key hybridTestKey) signer() PrivateSigner {
	return PrivateSigner{KeyID: key.id, PrivateKey: key.ed, MLDSA: key.ml}
}

func (key hybridTestKey) encoded() EncodedHybridKey {
	return EncodedHybridKey{ID: key.id, PublicKeys: []EncodedPublicKey{
		{Alg: AlgEd25519, PublicKeyBase64: base64.StdEncoding.EncodeToString(key.ed.Public().(ed25519.PublicKey))},
		{Alg: AlgMLDSA65, PublicKeyBase64: base64.StdEncoding.EncodeToString(key.ml.PublicKey().Bytes())},
	}}
}

func hybridTestRoot(t *testing.T, threshold int, keys ...hybridTestKey) Root {
	t.Helper()
	encoded := make([]EncodedHybridKey, 0, len(keys))
	for _, key := range keys {
		encoded = append(encoded, key.encoded())
	}
	root, err := NewHybridRoot(threshold, encoded)
	if err != nil {
		t.Fatalf("NewHybridRoot() error = %v", err)
	}
	return root
}

func signedHybridEnvelope(t *testing.T, payload []byte, root Root, signers ...hybridTestKey) []Signature {
	t.Helper()
	privateSigners := make([]PrivateSigner, 0, len(signers))
	for _, key := range signers {
		privateSigners = append(privateSigners, key.signer())
	}
	signatures, err := testConfig.SignWith(payload, privateSigners, root)
	if err != nil {
		t.Fatalf("SignWith() error = %v", err)
	}
	return signatures
}

func openSignatures(t *testing.T, payload []byte, signatures []Signature, root Root) ([]byte, error) {
	t.Helper()
	raw, err := testConfig.Marshal(payload, signatures, root)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	return testConfig.Open(raw, root)
}

func TestHybridEnvelopeOpensWithThresholdOfKeysThatBothVerify(t *testing.T) {
	a, b, c := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b"), newHybridTestKey(t, "key-c")
	root := hybridTestRoot(t, 2, a, b, c)
	payload := []byte(`{"sequence":7}`)
	signatures := signedHybridEnvelope(t, payload, root, a, c)

	raw, err := testConfig.Marshal(payload, signatures, root)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	opened, err := testConfig.Open(raw, root)

	if err != nil || string(opened) != string(payload) {
		t.Fatalf("Open() = %q, %v", opened, err)
	}
	var envelope Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.SchemaVersion != SchemaVersionHybrid || len(envelope.Signatures) != 4 {
		t.Fatalf("envelope = %+v, %v; want schema_version 2 with 4 signatures", envelope, err)
	}
}

func TestHybridEnvelopeCountsAKeyOnlyWhenBothSignaturesVerify(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	root := hybridTestRoot(t, 2, a, b)
	payload := []byte("payload")
	signatures := signedHybridEnvelope(t, payload, root, a, b)
	impostor := newHybridTestKey(t, "key-b")
	forged := signedHybridEnvelope(t, payload, hybridTestRoot(t, 2, a, impostor), impostor)
	tests := []struct {
		name   string
		mutate func([]Signature) []Signature
	}{
		{name: "Ed25519 only", mutate: func(signatures []Signature) []Signature {
			return []Signature{signatures[0], signatures[2]}
		}},
		{name: "ML-DSA only", mutate: func(signatures []Signature) []Signature {
			return []Signature{signatures[1], signatures[3]}
		}},
		{name: "ML-DSA of key b from another key", mutate: func(signatures []Signature) []Signature {
			return []Signature{signatures[0], signatures[1], signatures[2], forged[1]}
		}},
		{name: "Ed25519 of key b from another key", mutate: func(signatures []Signature) []Signature {
			return []Signature{signatures[0], signatures[1], forged[0], signatures[3]}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := openSignatures(t, payload, test.mutate(append([]Signature(nil), signatures...)), root)

			if !errors.Is(err, errTestThreshold) {
				t.Fatalf("Open() error = %v, want threshold error", err)
			}
		})
	}
}

func TestHybridEnvelopeIgnoresBoundedUnknownAlgorithms(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	root := hybridTestRoot(t, 2, a, b)
	payload := []byte("payload")
	signatures := signedHybridEnvelope(t, payload, root, a, b)
	future := Signature{KeyID: "key-a", Alg: "slh-dsa-shake-128s", SignatureBase64: base64.StdEncoding.EncodeToString(make([]byte, 7856))}
	oversized := Signature{KeyID: "key-a", Alg: "slh-dsa-shake-256f", SignatureBase64: base64.StdEncoding.EncodeToString(make([]byte, maxIgnoredSignatureBytes+1))}

	_, acceptedErr := openSignatures(t, payload, append(signatures, future), root)
	_, oversizedErr := openSignatures(t, payload, append(signatures, oversized), root)

	if acceptedErr != nil {
		t.Fatalf("Open() with an unknown algorithm error = %v", acceptedErr)
	}
	if oversizedErr == nil || !strings.Contains(oversizedErr.Error(), "exceeds") {
		t.Fatalf("Open() with an oversized unknown algorithm error = %v", oversizedErr)
	}
}

func TestHybridEnvelopeRejectsMalformedEntries(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	root := hybridTestRoot(t, 2, a, b)
	payload := []byte("payload")
	signatures := signedHybridEnvelope(t, payload, root, a, b)
	tests := []struct {
		name  string
		extra Signature
		want  string
	}{
		{name: "duplicate key and algorithm", extra: signatures[1], want: "duplicate ml-dsa-65 signature"},
		{name: "short ML-DSA signature", extra: Signature{KeyID: "key-c", Alg: AlgMLDSA65, SignatureBase64: base64.StdEncoding.EncodeToString(make([]byte, 64))}, want: "ML-DSA-65 signature encoding"},
		{name: "short Ed25519 signature", extra: Signature{KeyID: "key-c", Alg: AlgEd25519, SignatureBase64: base64.StdEncoding.EncodeToString(make([]byte, 32))}, want: "Ed25519 signature encoding"},
		{name: "missing algorithm", extra: Signature{KeyID: "key-c", SignatureBase64: signatures[0].SignatureBase64}, want: "invalid algorithm name"},
		{name: "upper-case algorithm", extra: Signature{KeyID: "key-c", Alg: "ED25519", SignatureBase64: signatures[0].SignatureBase64}, want: "invalid algorithm name"},
		{name: "invalid key id", extra: Signature{KeyID: "K", Alg: AlgEd25519, SignatureBase64: signatures[0].SignatureBase64}, want: "invalid key id"},
		{name: "not base64", extra: Signature{KeyID: "key-c", Alg: AlgEd25519, SignatureBase64: "%%%"}, want: "not valid base64"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := openSignatures(t, payload, append(append([]Signature(nil), signatures...), test.extra), root)

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Open() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestRootVersionSelectsTheOnlyAcceptedEnvelopeVersion(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	hybridRoot := hybridTestRoot(t, 2, a, b)
	edRoot, err := NewRoot(2, []EncodedKey{
		{ID: "key-a", PublicKeyBase64: base64.StdEncoding.EncodeToString(a.ed.Public().(ed25519.PublicKey))},
		{ID: "key-b", PublicKeyBase64: base64.StdEncoding.EncodeToString(b.ed.Public().(ed25519.PublicKey))},
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("payload")
	edSignatures, err := testConfig.SignWith(payload, []PrivateSigner{{KeyID: "key-a", PrivateKey: a.ed}, {KeyID: "key-b", PrivateKey: b.ed}}, edRoot)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := testConfig.Marshal(payload, edSignatures, edRoot)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := testConfig.Marshal(payload, signedHybridEnvelope(t, payload, hybridRoot, a, b), hybridRoot)
	if err != nil {
		t.Fatal(err)
	}
	withAlg := append([]Signature(nil), edSignatures...)
	withAlg[0].Alg = AlgEd25519
	v1WithAlg, err := testConfig.Marshal(payload, withAlg, edRoot)
	if err != nil {
		t.Fatal(err)
	}

	_, v1Err := testConfig.Open(v1, edRoot)
	_, v1UnderHybridErr := testConfig.Open(v1, hybridRoot)
	_, v2UnderV1Err := testConfig.Open(v2, edRoot)
	_, v1WithAlgErr := testConfig.Open(v1WithAlg, edRoot)

	if v1Err != nil {
		t.Fatalf("v1 envelope under v1 root error = %v", v1Err)
	}
	if v1UnderHybridErr == nil || !strings.Contains(v1UnderHybridErr.Error(), "want 2") {
		t.Fatalf("v1 envelope under hybrid root error = %v", v1UnderHybridErr)
	}
	if v2UnderV1Err == nil || !strings.Contains(v2UnderV1Err.Error(), "want 1") {
		t.Fatalf("v2 envelope under v1 root error = %v", v2UnderV1Err)
	}
	if v1WithAlgErr == nil || !strings.Contains(v1WithAlgErr.Error(), "names an algorithm") {
		t.Fatalf("v1 envelope with alg error = %v", v1WithAlgErr)
	}
	if strings.Contains(string(v1), `"alg"`) {
		t.Fatalf("v1 envelope bytes contain an alg field: %s", v1)
	}
}

func TestExternalMuSignatureVerifiesAsPureMLDSA(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	root := hybridTestRoot(t, 2, a, b)
	payload := []byte(`{"bundle":"large"}`)
	var signatures []Signature
	for _, key := range []hybridTestKey{a, b} {
		mu := testConfig.MLDSAMu(payload, key.ml.PublicKey())
		mlSignature, err := key.ml.Sign(nil, mu, crypto.MLDSAMu)
		if err != nil {
			t.Fatalf("sign mu: %v", err)
		}
		signatures = append(signatures,
			Signature{KeyID: key.id, Alg: AlgEd25519, SignatureBase64: base64.StdEncoding.EncodeToString(ed25519.Sign(key.ed, testConfig.Message(payload)))},
			Signature{KeyID: key.id, Alg: AlgMLDSA65, SignatureBase64: base64.StdEncoding.EncodeToString(mlSignature)},
		)
	}

	opened, err := openSignatures(t, payload, signatures, root)

	if err != nil || string(opened) != string(payload) {
		t.Fatalf("Open() = %q, %v", opened, err)
	}
	if mu := testConfig.MLDSAMu(payload, a.ml.PublicKey()); len(mu) != MLDSAMuSize {
		t.Fatalf("len(mu) = %d, want %d", len(mu), MLDSAMuSize)
	}
}

func TestNewHybridRootRejectsIncompleteOrAmbiguousKeys(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	edOnly := a.encoded()
	edOnly.PublicKeys = edOnly.PublicKeys[:1]
	twoEd := a.encoded()
	twoEd.PublicKeys[1] = twoEd.PublicKeys[0]
	twoML := a.encoded()
	twoML.PublicKeys[0] = twoML.PublicKeys[1]
	unknown := a.encoded()
	unknown.PublicKeys[1].Alg = "slh-dsa-shake-128s"
	badML := a.encoded()
	badML.PublicKeys[1].PublicKeyBase64 = base64.StdEncoding.EncodeToString(make([]byte, 100))
	notBase64 := a.encoded()
	notBase64.PublicKeys[0].PublicKeyBase64 = "%%%"
	sharedML := b.encoded()
	sharedML.PublicKeys[1] = a.encoded().PublicKeys[1]
	tests := []struct {
		name      string
		threshold int
		keys      []EncodedHybridKey
		want      string
	}{
		{name: "Ed25519 only", threshold: 2, keys: []EncodedHybridKey{edOnly, b.encoded()}, want: "exactly one"},
		{name: "two Ed25519", threshold: 2, keys: []EncodedHybridKey{twoEd, b.encoded()}, want: "duplicate or invalid ed25519"},
		{name: "two ML-DSA", threshold: 2, keys: []EncodedHybridKey{twoML, b.encoded()}, want: "duplicate ml-dsa-65"},
		{name: "unknown algorithm", threshold: 2, keys: []EncodedHybridKey{unknown, b.encoded()}, want: "unsupported algorithm"},
		{name: "invalid ML-DSA key", threshold: 2, keys: []EncodedHybridKey{badML, b.encoded()}, want: "invalid ml-dsa-65"},
		{name: "not base64", threshold: 2, keys: []EncodedHybridKey{notBase64, b.encoded()}, want: "not base64"},
		{name: "shared ML-DSA key", threshold: 2, keys: []EncodedHybridKey{a.encoded(), sharedML}, want: "share one public key"},
		{name: "duplicate id", threshold: 2, keys: []EncodedHybridKey{a.encoded(), a.encoded()}, want: "duplicate key id"},
		{name: "threshold of one", threshold: 1, keys: []EncodedHybridKey{a.encoded(), b.encoded()}, want: "below the minimum"},
		{name: "threshold above keys", threshold: 3, keys: []EncodedHybridKey{a.encoded(), b.encoded()}, want: "within the key count"},
		{name: "no keys", threshold: 2, keys: nil, want: "1-16 keys"},
		{name: "invalid id", threshold: 2, keys: []EncodedHybridKey{{ID: "K", PublicKeys: a.encoded().PublicKeys}, b.encoded()}, want: "invalid id"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewHybridRoot(test.threshold, test.keys)

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("NewHybridRoot() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestHybridSigningRefusesIncompleteOrUntrustedSigners(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	root := hybridTestRoot(t, 2, a, b)
	stranger := newHybridTestKey(t, "key-a")
	edRoot, err := NewRoot(2, []EncodedKey{
		{ID: "key-a", PublicKeyBase64: base64.StdEncoding.EncodeToString(a.ed.Public().(ed25519.PublicKey))},
		{ID: "key-b", PublicKeyBase64: base64.StdEncoding.EncodeToString(b.ed.Public().(ed25519.PublicKey))},
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		signers []PrivateSigner
		root    Root
		want    string
	}{
		{name: "missing ML-DSA key", signers: []PrivateSigner{{KeyID: "key-a", PrivateKey: a.ed}}, root: root, want: "needs both"},
		{name: "foreign ML-DSA key", signers: []PrivateSigner{{KeyID: "key-a", PrivateKey: a.ed, MLDSA: stranger.ml}}, root: root, want: "not present"},
		{name: "duplicate signer", signers: []PrivateSigner{a.signer(), a.signer()}, root: root, want: "duplicate signer"},
		{name: "invalid id", signers: []PrivateSigner{{KeyID: "K", PrivateKey: a.ed, MLDSA: a.ml}}, root: root, want: "invalid key id"},
		{name: "ML-DSA key for an Ed25519-only root", signers: []PrivateSigner{a.signer()}, root: edRoot, want: "Ed25519-only"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := testConfig.SignWith([]byte("payload"), test.signers, test.root)

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("SignWith() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestUsableRejectsAnIncompleteHybridRoot(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	root := hybridTestRoot(t, 2, a, b)
	missing := Root{Threshold: 2, Keys: root.Keys, MLDSA: map[string]*mldsa.PublicKey{"key-a": root.MLDSA["key-a"]}}
	renamed := Root{Threshold: 2, Keys: root.Keys, MLDSA: map[string]*mldsa.PublicKey{"key-a": root.MLDSA["key-a"], "key-z": root.MLDSA["key-b"]}}

	if err := testConfig.Usable(root); err != nil {
		t.Fatalf("Usable(complete) error = %v", err)
	}
	if err := testConfig.Usable(missing); err == nil || !strings.Contains(err.Error(), "both public keys") {
		t.Fatalf("Usable(missing) error = %v", err)
	}
	if err := testConfig.Usable(renamed); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("Usable(renamed) error = %v", err)
	}
}

func TestEncodeHybridKeysRoundTripsInIDOrder(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	root := hybridTestRoot(t, 2, b, a)

	encoded := EncodeHybridKeys(root)
	decoded, err := NewHybridRoot(2, encoded)

	if err != nil || len(encoded) != 2 || encoded[0].ID != "key-a" || encoded[0].PublicKeys[0].Alg != AlgEd25519 || encoded[0].PublicKeys[1].Alg != AlgMLDSA65 {
		t.Fatalf("EncodeHybridKeys() = %+v, round trip error %v", encoded, err)
	}
	if !decoded.MLDSA["key-b"].Equal(b.ml.PublicKey()) || !decoded.Keys["key-a"].Equal(a.ed.Public()) {
		t.Fatal("round-tripped root lost a key")
	}
}

func TestPeekSchemaVersionReadsOnlyTheVersion(t *testing.T) {
	version, err := PeekSchemaVersion([]byte(`{"schema_version":2,"anything":[1,2]}`), 64)
	if err != nil || version != 2 {
		t.Fatalf("PeekSchemaVersion() = %d, %v", version, err)
	}
	if _, err := PeekSchemaVersion([]byte(`{"schema_version":2}`), 4); err == nil {
		t.Fatal("PeekSchemaVersion() accepted an oversized document")
	}
	if _, err := PeekSchemaVersion([]byte(`not json`), 64); err == nil {
		t.Fatal("PeekSchemaVersion() accepted invalid JSON")
	}
}

func TestMarshalBoundsHybridSignatureCount(t *testing.T) {
	a, b := newHybridTestKey(t, "key-a"), newHybridTestKey(t, "key-b")
	root := hybridTestRoot(t, 2, a, b)
	tooMany := make([]Signature, MaxHybridSignatures+1)

	if _, err := testConfig.Marshal([]byte("payload"), tooMany, root); err == nil || !strings.Contains(err.Error(), "1-64") {
		t.Fatalf("Marshal() error = %v, want the hybrid bound", err)
	}
}
