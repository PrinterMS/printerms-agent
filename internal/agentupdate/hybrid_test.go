package agentupdate

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/signedenvelope"
)

type hybridSigner struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

func hybridTestRoot(t *testing.T, threshold int, edKeys map[string]ed25519.PrivateKey) (TrustRoot, map[string]hybridSigner) {
	t.Helper()
	publicKeys := make(map[string]ed25519.PublicKey, len(edKeys))
	mldsaKeys := make(map[string]*mldsa.PublicKey, len(edKeys))
	signers := make(map[string]hybridSigner, len(edKeys))
	for id, edKey := range edKeys {
		mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		publicKeys[id] = edKey.Public().(ed25519.PublicKey)
		mldsaKeys[id] = mlKey.PublicKey()
		signers[id] = hybridSigner{ed: edKey, ml: mlKey}
	}
	encoded, err := EncodeHybridTrustRoot(threshold, publicKeys, mldsaKeys, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatalf("EncodeHybridTrustRoot() error = %v", err)
	}
	root, err := ParseTrustRoot(encoded)
	if err != nil {
		t.Fatalf("ParseTrustRoot(hybrid) error = %v", err)
	}
	return root, signers
}

func newEd25519Keys(t *testing.T, count int) map[string]ed25519.PrivateKey {
	t.Helper()
	keys := make(map[string]ed25519.PrivateKey, count)
	for index := 1; index <= count; index++ {
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys["update-"+string(rune('0'+index))] = privateKey
	}
	return keys
}

func signHybridForTest(t *testing.T, payload []byte, root TrustRoot, signers map[string]hybridSigner, keyIDs ...string) []byte {
	t.Helper()
	private := make([]PrivateSigner, 0, len(keyIDs))
	for _, id := range keyIDs {
		private = append(private, PrivateSigner{KeyID: id, PrivateKey: signers[id].ed, MLDSA: signers[id].ml})
	}
	raw, err := Sign(payload, private, time.Now().UTC(), root)
	if err != nil {
		t.Fatalf("Sign(hybrid) error = %v", err)
	}
	return raw
}

func TestHybridRootSignsAndVerifiesOnlyHybridEnvelopes(t *testing.T) {
	now := time.Now().UTC()
	edKeys := newEd25519Keys(t, 3)
	root, signers := hybridTestRoot(t, 2, edKeys)
	payload := marshalManifest(t, validManifest(now, 4, "2.0.0"))

	hybrid := signHybridForTest(t, payload, root, signers, "update-1", "update-3")
	verified, err := Verify(hybrid, root, now)
	_, v1Err := Verify(signForTest(t, payload, edKeys, "update-1", "update-2"), root, now)

	if err != nil || verified.Manifest.Sequence != 4 {
		t.Fatalf("Verify(hybrid) = %+v, %v", verified, err)
	}
	if v1Err == nil || !strings.Contains(v1Err.Error(), "schema_version") {
		t.Fatalf("Verify(v1 envelope, hybrid root) error = %v", v1Err)
	}
	if !root.Hybrid() || root.ManifestPath("/data/agent-update-manifest.json") != "/data/agent-update-manifest.v2.json" {
		t.Fatalf("Hybrid() = %v, ManifestPath() = %q", root.Hybrid(), root.ManifestPath("/data/agent-update-manifest.json"))
	}
}

func TestHybridRootAssemblesExternalMuSignaturesFromKMS(t *testing.T) {
	now := time.Now().UTC()
	root, signers := hybridTestRoot(t, 2, newEd25519Keys(t, 2))
	payload := marshalManifest(t, validManifest(now, 5, "2.0.1"))
	mus := MLDSAMu(payload, root)
	var detached []Signature
	for id, signer := range signers {
		mlSignature, err := signer.ml.Sign(nil, mus[id], crypto.MLDSAMu)
		if err != nil {
			t.Fatal(err)
		}
		detached = append(detached,
			Signature{KeyID: id, Alg: signedenvelope.AlgEd25519, SignatureBase64: base64.StdEncoding.EncodeToString(ed25519.Sign(signer.ed, SignatureMessage(payload)))},
			Signature{KeyID: id, Alg: signedenvelope.AlgMLDSA65, SignatureBase64: base64.StdEncoding.EncodeToString(mlSignature)},
		)
	}

	raw, err := Assemble(payload, detached, now, root)

	if err != nil {
		t.Fatalf("Assemble() error = %v", err)
	}
	if _, err := Verify(raw, root, now); err != nil {
		t.Fatalf("Verify(assembled) error = %v", err)
	}
	if len(mus) != 2 {
		t.Fatalf("MLDSAMu() returned %d keys, want 2", len(mus))
	}
}

func TestParseTrustRootRejectsUnknownSchemaAndIncompleteHybridDocuments(t *testing.T) {
	for _, test := range []struct {
		name     string
		document string
		want     string
	}{
		{name: "unknown schema", document: `{"schema_version":3}`, want: "want 1 or 2"},
		{name: "hybrid without origins", document: `{"schema_version":2,"threshold":2,"keys":[],"allowed_origins":[]}`, want: "1-16 keys"},
		{name: "hybrid with v1 key shape", document: `{"schema_version":2,"threshold":2,"keys":[{"id":"update-1","public_key_base64":"AA=="}],"allowed_origins":["https://updates.printerms.com"]}`, want: "unknown field"},
		{name: "not JSON", document: `nope`, want: "decode update trust root"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseTrustRoot(base64.StdEncoding.EncodeToString([]byte(test.document)))

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ParseTrustRoot() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestHybridStoreUsesOwnFilesAndTheEd25519HighWaterAsFloor(t *testing.T) {
	now := time.Now().UTC()
	edKeys := newEd25519Keys(t, 2)
	v1Root, err := newTrustRoot(2, map[string]ed25519.PublicKey{
		"update-1": edKeys["update-1"].Public().(ed25519.PublicKey),
		"update-2": edKeys["update-2"].Public().(ed25519.PublicKey),
	}, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent-update-manifest.json")
	v1Store := NewStore(path, v1Root, func() time.Time { return now })
	if err := v1Store.Load(); err != nil {
		t.Fatal(err)
	}
	release10 := marshalManifest(t, validManifest(now, 10, "1.9.0"))
	v1Envelope := signForTest(t, release10, edKeys, "update-1", "update-2")
	if _, err := v1Store.Install(v1Envelope); err != nil {
		t.Fatal(err)
	}
	root, signers := hybridTestRoot(t, 2, edKeys)
	store := NewStore(path, root, func() time.Time { return now })

	loadErr := store.Load()
	_, rollbackErr := store.Install(signHybridForTest(t, marshalManifest(t, validManifest(now, 9, "1.8.0")), root, signers, "update-1", "update-2"))
	sameRelease, sameErr := store.Install(signHybridForTest(t, release10, root, signers, "update-1", "update-2"))
	resigned, resignedErr := store.Install(signHybridForTest(t, release10, root, signers, "update-1", "update-2"))
	changed := validManifest(now, 10, "1.9.0")
	changed.Artifacts[0].Size++
	_, equivocationErr := store.Install(signHybridForTest(t, marshalManifest(t, changed), root, signers, "update-1", "update-2"))

	if loadErr != nil {
		t.Fatalf("Load() error = %v", loadErr)
	}
	if !errors.Is(rollbackErr, ErrRollback) {
		t.Fatalf("Install(sequence 9) error = %v, want rollback below the Ed25519 floor", rollbackErr)
	}
	if sameErr != nil || !sameRelease {
		t.Fatalf("Install(sequence 10 re-signed) = %v, %v", sameRelease, sameErr)
	}
	if resignedErr != nil || !resigned {
		t.Fatalf("Install(same payload, new envelope) = %v, %v", resigned, resignedErr)
	}
	if !errors.Is(equivocationErr, ErrEquivocation) {
		t.Fatalf("Install(changed payload at 10) error = %v, want equivocation", equivocationErr)
	}
	persistedV1, err := os.ReadFile(path)
	if err != nil || string(persistedV1) != string(v1Envelope) {
		t.Fatalf("Ed25519-only manifest file changed: %v", err)
	}
	if _, err := os.Stat(strings.TrimSuffix(path, ".json") + ".v2.json.state"); err != nil {
		t.Fatalf("hybrid high-water state missing: %v", err)
	}
	if !store.Hybrid() {
		t.Fatal("Hybrid() = false for a hybrid store")
	}
}

func TestHybridStoreRecordsTheFloorDigestFromItsPersistedManifest(t *testing.T) {
	now := time.Now().UTC()
	edKeys := newEd25519Keys(t, 2)
	root, signers := hybridTestRoot(t, 2, edKeys)
	path := filepath.Join(t.TempDir(), "agent-update-manifest.json")
	if err := os.WriteFile(path+".state", []byte(`{"sequence":10,"digest":"`+strings.Repeat("a", 64)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root.ManifestPath(path), signHybridForTest(t, marshalManifest(t, validManifest(now, 10, "1.9.0")), root, signers, "update-1", "update-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewStore(path, root, func() time.Time { return now })
	changed := validManifest(now, 10, "1.9.0")
	changed.Artifacts[0].Size++

	loadErr := store.Load()
	_, equivocationErr := store.Install(signHybridForTest(t, marshalManifest(t, changed), root, signers, "update-1", "update-2"))

	if loadErr != nil || store.Current() == nil {
		t.Fatalf("Load() error = %v, current = %v", loadErr, store.Current())
	}
	if !errors.Is(equivocationErr, ErrEquivocation) {
		t.Fatalf("Install(changed payload at the floor) error = %v, want equivocation", equivocationErr)
	}
}

func TestHybridStoreRefusesAnUnreadableEd25519Floor(t *testing.T) {
	root, _ := hybridTestRoot(t, 2, newEd25519Keys(t, 2))
	path := filepath.Join(t.TempDir(), "agent-update-manifest.json")
	if err := os.WriteFile(path+".state", []byte(`{"sequence":0}`), 0o600); err != nil {
		t.Fatal(err)
	}

	err := NewStore(path, root, nil).Load()

	if err == nil || !strings.Contains(err.Error(), "high-water floor") {
		t.Fatalf("Load() error = %v, want the floor error", err)
	}
}

func TestEd25519RootKeepsTheManifestPath(t *testing.T) {
	root, _ := testRoot(t, 2, 2)

	if root.Hybrid() || root.ManifestPath("/data/agent-update-manifest.json") != "/data/agent-update-manifest.json" {
		t.Fatalf("Ed25519-only root: Hybrid() = %v, ManifestPath() = %q", root.Hybrid(), root.ManifestPath("/data/agent-update-manifest.json"))
	}
	if len(MLDSAMu([]byte("payload"), root)) != 0 {
		t.Fatal("MLDSAMu() returned mu for an Ed25519-only root")
	}
}
