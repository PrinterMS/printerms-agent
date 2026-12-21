package signedenvelope

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
)

const (
	SchemaVersionHybrid = 2
	// ADR-0060
	MaxHybridSignatures = 64
	AlgEd25519          = "ed25519"
	AlgMLDSA65          = "ml-dsa-65"
	// ADR-0060
	MLDSAContext             = "PrinterMS signed envelope v2"
	MLDSAMuSize              = 64
	maxIgnoredSignatureBytes = 16 << 10
)

const RootSchemaVersionHybrid = 2

var algPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)

func PeekSchemaVersion(raw []byte, maxBytes int) (int, error) {
	if len(raw) > maxBytes {
		return 0, fmt.Errorf("document exceeds %d bytes", maxBytes)
	}
	var document struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return 0, fmt.Errorf("read schema_version: %w", err)
	}
	return document.SchemaVersion, nil
}

type EncodedHybridKey struct {
	ID         string             `json:"id"`
	PublicKeys []EncodedPublicKey `json:"public_keys"`
}

type EncodedPublicKey struct {
	Alg             string `json:"alg"`
	PublicKeyBase64 string `json:"public_key_base64"`
}

// ADR-0060
func NewHybridRoot(threshold int, encodedKeys []EncodedHybridKey) (Root, error) {
	if err := validateRootSize(threshold, len(encodedKeys)); err != nil {
		return Root{}, err
	}
	root := Root{
		Threshold: threshold,
		Keys:      make(map[string]ed25519.PublicKey, len(encodedKeys)),
		MLDSA:     make(map[string]*mldsa.PublicKey, len(encodedKeys)),
	}
	owners := make(map[string]string, 2*len(encodedKeys))
	for i, key := range encodedKeys {
		if !validKeyID(key.ID) {
			return Root{}, fmt.Errorf("trust root keys[%d] has invalid id", i)
		}
		if _, exists := root.Keys[key.ID]; exists {
			return Root{}, fmt.Errorf("trust root contains duplicate key id %q", key.ID)
		}
		edKey, mlKey, err := parseHybridPublicKeys(key.PublicKeys)
		if err != nil {
			return Root{}, fmt.Errorf("trust root keys[%d]: %w", i, err)
		}
		for _, encoded := range []string{AlgEd25519 + ":" + string(edKey), AlgMLDSA65 + ":" + string(mlKey.Bytes())} {
			if existing, exists := owners[encoded]; exists {
				return Root{}, fmt.Errorf("trust root keys %q and %q share one public key", existing, key.ID)
			}
			owners[encoded] = key.ID
		}
		root.Keys[key.ID] = edKey
		root.MLDSA[key.ID] = mlKey
	}
	return root, nil
}

func parseHybridPublicKeys(encoded []EncodedPublicKey) (ed25519.PublicKey, *mldsa.PublicKey, error) {
	if len(encoded) != 2 {
		return nil, nil, fmt.Errorf("must hold exactly one %s and one %s public key", AlgEd25519, AlgMLDSA65)
	}
	var edKey ed25519.PublicKey
	var mlKey *mldsa.PublicKey
	for _, publicKey := range encoded {
		decoded, err := base64.StdEncoding.Strict().DecodeString(publicKey.PublicKeyBase64)
		if err != nil {
			return nil, nil, fmt.Errorf("%s public key is not base64", publicKey.Alg)
		}
		switch publicKey.Alg {
		case AlgEd25519:
			if edKey != nil || len(decoded) != ed25519.PublicKeySize {
				return nil, nil, fmt.Errorf("has a duplicate or invalid %s public key", AlgEd25519)
			}
			edKey = decoded
		case AlgMLDSA65:
			if mlKey != nil {
				return nil, nil, fmt.Errorf("has a duplicate %s public key", AlgMLDSA65)
			}
			if mlKey, err = mldsa.NewPublicKey(mldsa.MLDSA65(), decoded); err != nil {
				return nil, nil, fmt.Errorf("has an invalid %s public key", AlgMLDSA65)
			}
		default:
			return nil, nil, fmt.Errorf("has a public key for unsupported algorithm %q", publicKey.Alg)
		}
	}
	if edKey == nil || mlKey == nil {
		return nil, nil, fmt.Errorf("must hold exactly one %s and one %s public key", AlgEd25519, AlgMLDSA65)
	}
	return edKey, mlKey, nil
}

func EncodeHybridKeys(root Root) []EncodedHybridKey {
	encoded := make([]EncodedHybridKey, 0, len(root.Keys))
	for _, id := range slices.Sorted(maps.Keys(root.Keys)) {
		publicKeys := []EncodedPublicKey{{Alg: AlgEd25519, PublicKeyBase64: base64.StdEncoding.EncodeToString(root.Keys[id])}}
		if key := root.MLDSA[id]; key != nil {
			publicKeys = append(publicKeys, EncodedPublicKey{Alg: AlgMLDSA65, PublicKeyBase64: base64.StdEncoding.EncodeToString(key.Bytes())})
		}
		encoded = append(encoded, EncodedHybridKey{ID: id, PublicKeys: publicKeys})
	}
	return encoded
}

// ADR-0060
func (config Config) MLDSAMu(payload []byte, key *mldsa.PublicKey) []byte {
	hash := sha3.NewSHAKE256()
	_, _ = hash.Write(sha3.SumSHAKE256(key.Bytes(), 64))
	_, _ = hash.Write([]byte{0, byte(len(MLDSAContext))})
	_, _ = hash.Write([]byte(MLDSAContext))
	_, _ = hash.Write(config.Message(payload))
	mu := make([]byte, MLDSAMuSize)
	_, _ = hash.Read(mu)
	return mu
}

func (config Config) signHybrid(i int, signer PrivateSigner, message []byte, root Root) ([]Signature, error) {
	if len(signer.PrivateKey) != ed25519.PrivateKeySize || signer.MLDSA == nil {
		return nil, fmt.Errorf("signers[%d] needs both an Ed25519 and an %s private key for the hybrid %s trust root", i, AlgMLDSA65, config.SignerRootName)
	}
	trustedEd, trustedEdOK := root.Keys[signer.KeyID]
	trustedML, trustedMLOK := root.MLDSA[signer.KeyID]
	derivedEd, ok := signer.PrivateKey.Public().(ed25519.PublicKey)
	if !trustedEdOK || !trustedMLOK || !ok || !trustedEd.Equal(derivedEd) || !trustedML.Equal(signer.MLDSA.PublicKey()) {
		return nil, fmt.Errorf("signers[%d] key %q is not present in the %s trust root", i, signer.KeyID, config.SignerRootName)
	}
	mlSignature, err := signer.MLDSA.Sign(nil, message, &mldsa.Options{Context: MLDSAContext})
	if err != nil {
		return nil, fmt.Errorf("signers[%d] %s signature: %w", i, AlgMLDSA65, err)
	}
	return []Signature{
		{KeyID: signer.KeyID, Alg: AlgEd25519, SignatureBase64: base64.StdEncoding.EncodeToString(ed25519.Sign(signer.PrivateKey, message))},
		{KeyID: signer.KeyID, Alg: AlgMLDSA65, SignatureBase64: base64.StdEncoding.EncodeToString(mlSignature)},
	}, nil
}

// ADR-0060
func (config Config) verifyHybrid(payload []byte, signatures []Signature, root Root) error {
	type entry struct{ keyID, alg string }
	seen := make(map[entry]struct{}, len(signatures))
	verified := make(map[entry]bool, len(signatures))
	message := config.Message(payload)
	for i, signature := range signatures {
		if !validKeyID(signature.KeyID) {
			return fmt.Errorf("signatures[%d] has invalid key id", i)
		}
		if !algPattern.MatchString(signature.Alg) {
			return fmt.Errorf("signatures[%d] has invalid algorithm name", i)
		}
		key := entry{signature.KeyID, signature.Alg}
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate %s signature for key id %q", signature.Alg, signature.KeyID)
		}
		seen[key] = struct{}{}
		decoded, err := base64.StdEncoding.Strict().DecodeString(signature.SignatureBase64)
		if err != nil {
			return fmt.Errorf("signatures[%d] is not valid base64", i)
		}
		switch signature.Alg {
		case AlgEd25519:
			if len(decoded) != ed25519.SignatureSize {
				return fmt.Errorf("signatures[%d] is not a valid Ed25519 signature encoding", i)
			}
			if publicKey, trusted := root.Keys[signature.KeyID]; trusted {
				verified[key] = ed25519.Verify(publicKey, message, decoded)
			}
		case AlgMLDSA65:
			if len(decoded) != mldsa.MLDSA65SignatureSize {
				return fmt.Errorf("signatures[%d] is not a valid ML-DSA-65 signature encoding", i)
			}
			if publicKey, trusted := root.MLDSA[signature.KeyID]; trusted {
				verified[key] = mldsa.Verify(publicKey, message, decoded, &mldsa.Options{Context: MLDSAContext}) == nil
			}
		default:
			if len(decoded) > maxIgnoredSignatureBytes {
				return fmt.Errorf("signatures[%d] of ignored algorithm %q exceeds %d bytes", i, signature.Alg, maxIgnoredSignatureBytes)
			}
		}
	}
	valid := 0
	for id := range root.Keys {
		if verified[entry{id, AlgEd25519}] && verified[entry{id, AlgMLDSA65}] {
			valid++
		}
	}
	if valid < root.Threshold {
		return fmt.Errorf("%w: got %d keys with valid %s and %s signatures, need %d",
			config.ErrSignatureThreshold, valid, AlgEd25519, AlgMLDSA65, root.Threshold)
	}
	return nil
}
