package signedenvelope

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"

	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	SchemaVersion = 1
	MaxSignatures = 16
	// ADR-0060
	MinThreshold = 2
)

var keyIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,80}$`)

// ADR-0060
type Envelope struct {
	SchemaVersion int         `json:"schema_version"`
	PayloadBase64 string      `json:"payload_base64"`
	Signatures    []Signature `json:"signatures"`
}

// ADR-0060
type Signature struct {
	KeyID           string `json:"key_id"`
	Alg             string `json:"alg,omitempty"`
	SignatureBase64 string `json:"signature_base64"`
}

type PrivateSigner struct {
	KeyID      string
	PrivateKey ed25519.PrivateKey
	MLDSA      *mldsa.PrivateKey
}

type EncodedKey struct {
	ID              string `json:"id"`
	PublicKeyBase64 string `json:"public_key_base64"`
}

type Root struct {
	Threshold int
	Keys      map[string]ed25519.PublicKey
	MLDSA     map[string]*mldsa.PublicKey
}

func (root Root) Hybrid() bool { return len(root.MLDSA) != 0 }

type Config struct {
	Context               string
	MaxEnvelopeBytes      int
	MaxPayloadBytes       int
	EnvelopeDepth         int
	RootName              string
	SignerRootName        string
	EnvelopeName          string
	AssembledName         string
	OversizedName         string
	ErrSignatureThreshold error
}

func validKeyID(id string) bool { return keyIDPattern.MatchString(id) }

func NewRoot(threshold int, encodedKeys []EncodedKey) (Root, error) {
	if err := validateRootSize(threshold, len(encodedKeys)); err != nil {
		return Root{}, err
	}
	return parseKeys(threshold, encodedKeys)
}

func validateRootSize(threshold, keyCount int) error {
	if keyCount == 0 || keyCount > MaxSignatures {
		return fmt.Errorf("trust root must contain 1-%d keys", MaxSignatures)
	}
	if threshold < MinThreshold {
		return fmt.Errorf("trust root threshold %d is below the minimum of %d", threshold, MinThreshold)
	}
	if threshold > keyCount {
		return errors.New("trust root threshold must be within the key count")
	}
	return nil
}

// ADR-0060
func parseKeys(threshold int, encodedKeys []EncodedKey) (Root, error) {
	keys := make(map[string]ed25519.PublicKey, len(encodedKeys))
	publicKeys := make(map[string]string, len(encodedKeys))
	for i, key := range encodedKeys {
		if !validKeyID(key.ID) {
			return Root{}, fmt.Errorf("trust root keys[%d] has invalid id", i)
		}
		if _, exists := keys[key.ID]; exists {
			return Root{}, fmt.Errorf("trust root contains duplicate key id %q", key.ID)
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(key.PublicKeyBase64)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return Root{}, fmt.Errorf("trust root keys[%d] has invalid Ed25519 public key", i)
		}
		if existing, exists := publicKeys[string(decoded)]; exists {
			return Root{}, fmt.Errorf("trust root keys %q and %q share one public key", existing, key.ID)
		}
		publicKeys[string(decoded)] = key.ID
		keys[key.ID] = append(ed25519.PublicKey(nil), decoded...)
	}
	return Root{Threshold: threshold, Keys: keys}, nil
}

func EncodeKeys(keys map[string]ed25519.PublicKey) []EncodedKey {
	encoded := make([]EncodedKey, 0, len(keys))
	for _, id := range slices.Sorted(maps.Keys(keys)) {
		encoded = append(encoded, EncodedKey{ID: id, PublicKeyBase64: base64.StdEncoding.EncodeToString(keys[id])})
	}
	return encoded
}

// ADR-0060
func (config Config) Usable(root Root) error {
	if len(root.Keys) == 0 {
		return fmt.Errorf("%s trust root is unavailable", config.RootName)
	}
	if root.Threshold < MinThreshold || root.Threshold > len(root.Keys) {
		return fmt.Errorf("%s trust root threshold %d is outside %d..%d", config.RootName, root.Threshold, MinThreshold, len(root.Keys))
	}
	if root.Hybrid() {
		if len(root.MLDSA) != len(root.Keys) {
			return fmt.Errorf("%s hybrid trust root must hold both public keys for every key id", config.RootName)
		}
		for id, key := range root.MLDSA {
			if _, ok := root.Keys[id]; !ok || key == nil || key.Parameters() != mldsa.MLDSA65() {
				return fmt.Errorf("%s hybrid trust root key %q is incomplete", config.RootName, id)
			}
		}
	}
	return nil
}

// ADR-0060
func (config Config) Message(payload []byte) []byte {
	message := make([]byte, 0, len(config.Context)+len(payload))
	message = append(message, config.Context...)
	return append(message, payload...)
}

// ADR-0060
func (config Config) SignWith(payload []byte, signers []PrivateSigner, root Root) ([]Signature, error) {
	if len(signers) == 0 || len(signers) > MaxSignatures {
		return nil, fmt.Errorf("signing requires 1-%d keys", MaxSignatures)
	}
	sign := config.signEd25519
	if root.Hybrid() {
		sign = config.signHybrid
	}
	message := config.Message(payload)
	signatures := make([]Signature, 0, 2*len(signers))
	seen := make(map[string]struct{}, len(signers))
	for i, signer := range signers {
		if !validKeyID(signer.KeyID) {
			return nil, fmt.Errorf("signers[%d] has invalid key id", i)
		}
		if _, exists := seen[signer.KeyID]; exists {
			return nil, fmt.Errorf("duplicate signer key id %q", signer.KeyID)
		}
		seen[signer.KeyID] = struct{}{}
		signed, err := sign(i, signer, message, root)
		if err != nil {
			return nil, err
		}
		signatures = append(signatures, signed...)
	}
	return signatures, nil
}

func (config Config) signEd25519(i int, signer PrivateSigner, message []byte, root Root) ([]Signature, error) {
	if len(signer.PrivateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("signers[%d] has invalid Ed25519 private key", i)
	}
	if signer.MLDSA != nil {
		return nil, fmt.Errorf("signers[%d] has an ML-DSA key, but the %s trust root is Ed25519-only", i, config.SignerRootName)
	}
	trustedKey, trusted := root.Keys[signer.KeyID]
	derivedKey, ok := signer.PrivateKey.Public().(ed25519.PublicKey)
	if !trusted || !ok || !trustedKey.Equal(derivedKey) {
		return nil, fmt.Errorf("signers[%d] key %q is not present in the %s trust root", i, signer.KeyID, config.SignerRootName)
	}
	signature := ed25519.Sign(signer.PrivateKey, message)
	return []Signature{{KeyID: signer.KeyID, SignatureBase64: base64.StdEncoding.EncodeToString(signature)}}, nil
}

func (config Config) Marshal(payload []byte, signatures []Signature, root Root) ([]byte, error) {
	schemaVersion, maxSignatures := SchemaVersion, MaxSignatures
	if root.Hybrid() {
		schemaVersion, maxSignatures = SchemaVersionHybrid, MaxHybridSignatures
	}
	if len(signatures) == 0 || len(signatures) > maxSignatures {
		return nil, fmt.Errorf("assembling requires 1-%d signatures", maxSignatures)
	}
	envelope := Envelope{
		SchemaVersion: schemaVersion,
		PayloadBase64: base64.StdEncoding.EncodeToString(payload),
		Signatures:    append([]Signature(nil), signatures...),
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	if len(raw) > config.MaxEnvelopeBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", config.OversizedName, config.MaxEnvelopeBytes)
	}
	return raw, nil
}

func (config Config) AssembledError(err error) error {
	return fmt.Errorf("verify assembled %s envelope: %w", config.AssembledName, err)
}

// ADR-0060
func (config Config) Open(raw []byte, root Root) ([]byte, error) {
	if err := config.Usable(root); err != nil {
		return nil, err
	}
	var envelope Envelope
	if err := strictjson.Decode(raw, &envelope, config.MaxEnvelopeBytes, config.EnvelopeDepth); err != nil {
		return nil, fmt.Errorf("decode %s envelope: %w", config.EnvelopeName, err)
	}
	schemaVersion, maxSignatures, verify := SchemaVersion, MaxSignatures, config.verifySignatures
	if root.Hybrid() {
		schemaVersion, maxSignatures, verify = SchemaVersionHybrid, MaxHybridSignatures, config.verifyHybrid
	}
	if envelope.SchemaVersion != schemaVersion {
		return nil, fmt.Errorf("envelope schema_version = %d, want %d", envelope.SchemaVersion, schemaVersion)
	}
	if len(envelope.Signatures) == 0 || len(envelope.Signatures) > maxSignatures {
		return nil, fmt.Errorf("envelope must contain 1-%d signatures", maxSignatures)
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(envelope.PayloadBase64)
	if err != nil || len(payload) > config.MaxPayloadBytes {
		return nil, errors.New("envelope payload is invalid or oversized")
	}
	if err := verify(payload, envelope.Signatures, root); err != nil {
		return nil, err
	}
	return payload, nil
}

func (config Config) verifySignatures(payload []byte, signatures []Signature, root Root) error {
	seen := make(map[string]struct{}, len(signatures))
	valid := 0
	message := config.Message(payload)
	for i, signature := range signatures {
		if !validKeyID(signature.KeyID) {
			return fmt.Errorf("signatures[%d] has invalid key id", i)
		}
		if signature.Alg != "" {
			return fmt.Errorf("signatures[%d] names an algorithm, which a schema_version 1 envelope does not allow", i)
		}
		if _, exists := seen[signature.KeyID]; exists {
			return fmt.Errorf("duplicate signature key id %q", signature.KeyID)
		}
		seen[signature.KeyID] = struct{}{}
		decoded, err := base64.StdEncoding.Strict().DecodeString(signature.SignatureBase64)
		if err != nil || len(decoded) != ed25519.SignatureSize {
			return fmt.Errorf("signatures[%d] is not a valid Ed25519 signature encoding", i)
		}
		publicKey, trusted := root.Keys[signature.KeyID]
		if trusted && ed25519.Verify(publicKey, message, decoded) {
			valid++
		}
	}
	if valid < root.Threshold {
		return fmt.Errorf("%w: got %d valid trusted signatures, need %d", config.ErrSignatureThreshold, valid, root.Threshold)
	}
	return nil
}

func Digests(raw, payload []byte) (envelopeDigest, payloadDigest string) {
	envelopeHash := sha256.Sum256(raw)
	payloadHash := sha256.Sum256(payload)
	return hex.EncodeToString(envelopeHash[:]), hex.EncodeToString(payloadHash[:])
}
