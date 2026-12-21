package modeldefs

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/PrinterMS/printerms-agent/internal/signedenvelope"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	EnvelopeSchemaVersion = 1
	BundleSchemaVersion   = 1
	RootSchemaVersion     = 1
	MaxEnvelopeBytes      = 1 << 20
	maxPayloadBytes       = 768 << 10
	maxDefinitions        = 5000
	maxPatternBytes       = 256
	minPriority           = -1000
	maxPriority           = 1000
	maxBundleLifetime     = 90 * 24 * time.Hour
	maxClockSkew          = 15 * time.Minute
	MaxSequenceAdvance    = 1000
	MaxDefinitionBytes    = 64 << 10
	// ADR-0104
	MinTrustRootThreshold = 2
)

const signatureContext = "PrinterMS model definitions envelope v1\x00"

var (
	ErrExpired            = errors.New("model definitions expired")
	ErrSignatureThreshold = errors.New("model definition signature threshold not met")
	ErrRollback           = errors.New("model definition rollback rejected")
	ErrEquivocation       = errors.New("model definition sequence reused with different content")
	ErrSequenceJump       = errors.New("model definition sequence jump rejected")

	idPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,80}$`)
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,80}$`)
	oidPattern     = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*$`)
)

type Envelope = signedenvelope.Envelope

type Signature = signedenvelope.Signature

// ADR-0104
type Bundle struct {
	SchemaVersion int          `json:"schema_version"`
	Sequence      uint64       `json:"sequence"`
	Version       string       `json:"version"`
	IssuedAt      string       `json:"issued_at"`
	ExpiresAt     string       `json:"expires_at"`
	Purpose       string       `json:"purpose,omitempty"`
	Definitions   []Definition `json:"definitions"`
}

// ADR-0104
const PurposeShadow = "shadow"

type Definition struct {
	ID                string                    `json:"id"`
	Priority          int                       `json:"priority"`
	Manufacturer      string                    `json:"manufacturer"`
	ModelPattern      string                    `json:"model_pattern,omitempty"`
	FirmwarePattern   string                    `json:"firmware_pattern,omitempty"`
	SysObjectIDPrefix string                    `json:"sys_object_id_prefix,omitempty"`
	SysDescrPattern   string                    `json:"sys_descr_pattern,omitempty"`
	CounterStrategy   string                    `json:"counter_strategy"`
	TotalIsMono       bool                      `json:"total_is_mono,omitempty"`
	TonerStrategy     string                    `json:"toner_strategy"`
	ErrorStrategy     string                    `json:"error_strategy"`
	SerialOIDs        []string                  `json:"serial_oids,omitempty"`
	ScalarCounter     *ScalarCounterDefinition  `json:"scalar_counter,omitempty"`
	IndexedCounter    *IndexedCounterDefinition `json:"indexed_counter,omitempty"`
	ScalarToners      []ScalarTonerDefinition   `json:"scalar_toners,omitempty"`
	IndexedToner      *IndexedTonerDefinition   `json:"indexed_toner,omitempty"`
	ScalarErrors      []ScalarErrorDefinition   `json:"scalar_errors,omitempty"`
	IndexedError      *IndexedErrorDefinition   `json:"indexed_error,omitempty"`
}

type Identity struct {
	Manufacturer string
	Model        string
	Firmware     string
	SysObjectID  string
	SysDescr     string
}

type Selection struct {
	DefinitionID      string
	BundleVersion     string
	DefinitionVersion string
	CounterStrategy   string
	TotalIsMono       bool
	TonerStrategy     string
	ErrorStrategy     string
	SerialOIDs        []string
	ScalarCounter     *ScalarCounterDefinition
	IndexedCounter    *IndexedCounterDefinition
	ScalarToners      []ScalarTonerDefinition
	IndexedToner      *IndexedTonerDefinition
	ScalarErrors      []ScalarErrorDefinition
	IndexedError      *IndexedErrorDefinition
}

// ADR-0104
type TrustRoot struct {
	threshold int
	keys      map[string]ed25519.PublicKey
	mldsa     map[string]*mldsa.PublicKey
}

type encodedTrustRoot struct {
	SchemaVersion int                         `json:"schema_version"`
	Threshold     int                         `json:"threshold"`
	Keys          []signedenvelope.EncodedKey `json:"keys"`
}

type encodedHybridTrustRoot struct {
	SchemaVersion int                               `json:"schema_version"`
	Threshold     int                               `json:"threshold"`
	Keys          []signedenvelope.EncodedHybridKey `json:"keys"`
}

var envelopeConfig = signedenvelope.Config{
	Context:               signatureContext,
	MaxEnvelopeBytes:      MaxEnvelopeBytes,
	MaxPayloadBytes:       maxPayloadBytes,
	EnvelopeDepth:         16,
	RootName:              "model definition",
	SignerRootName:        "model definition",
	EnvelopeName:          "model definition",
	AssembledName:         "model definition",
	OversizedName:         "signed envelope",
	ErrSignatureThreshold: ErrSignatureThreshold,
}

type Verified struct {
	Bundle         Bundle
	EnvelopeDigest string
	PayloadDigest  string
	expiresAt      time.Time
	definitions    []compiledDefinition
	index          definitionIndex
}

type definitionIndex struct {
	byManufacturer map[string][]int
	wildcard       []int
}

func newDefinitionIndex(definitions []compiledDefinition) definitionIndex {
	index := definitionIndex{byManufacturer: make(map[string][]int)}
	for i, compiled := range definitions {
		if compiled.definition.Manufacturer == "*" {
			index.wildcard = append(index.wildcard, i)
			continue
		}
		key := manufacturerKey(compiled.definition.Manufacturer)
		index.byManufacturer[key] = append(index.byManufacturer[key], i)
	}
	return index
}

func (index definitionIndex) candidates(manufacturer string) []int {
	exact := index.byManufacturer[manufacturerKey(manufacturer)]
	merged := make([]int, 0, len(exact)+len(index.wildcard))
	i, j := 0, 0
	for i < len(exact) || j < len(index.wildcard) {
		if j == len(index.wildcard) || (i < len(exact) && exact[i] < index.wildcard[j]) {
			merged = append(merged, exact[i])
			i++
		} else {
			merged = append(merged, index.wildcard[j])
			j++
		}
	}
	return merged
}

func manufacturerKey(manufacturer string) string {
	var key strings.Builder
	for _, r := range strings.TrimSpace(manufacturer) {
		smallest := r
		for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
			if folded < smallest {
				smallest = folded
			}
		}
		key.WriteRune(smallest)
	}
	return key.String()
}

type compiledDefinition struct {
	definition Definition
	model      *regexp.Regexp
	firmware   *regexp.Regexp
	sysDescr   *regexp.Regexp
}

func ParseTrustRoot(encoded string) (TrustRoot, error) {
	if strings.TrimSpace(encoded) == "" {
		return TrustRoot{}, errors.New("model definition trust root is empty")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return TrustRoot{}, fmt.Errorf("decode trust root base64: %w", err)
	}
	schemaVersion, err := signedenvelope.PeekSchemaVersion(raw, 64<<10)
	if err != nil {
		return TrustRoot{}, fmt.Errorf("decode trust root: %w", err)
	}
	var root signedenvelope.Root
	switch schemaVersion {
	case RootSchemaVersion:
		var document encodedTrustRoot
		if err := strictjson.Decode(raw, &document, 64<<10, 8); err != nil {
			return TrustRoot{}, fmt.Errorf("decode trust root: %w", err)
		}
		root, err = signedenvelope.NewRoot(document.Threshold, document.Keys)
	case signedenvelope.RootSchemaVersionHybrid:
		var document encodedHybridTrustRoot
		if err := strictjson.Decode(raw, &document, 64<<10, 8); err != nil {
			return TrustRoot{}, fmt.Errorf("decode trust root: %w", err)
		}
		root, err = signedenvelope.NewHybridRoot(document.Threshold, document.Keys)
	default:
		return TrustRoot{}, fmt.Errorf("trust root schema_version = %d, want %d or %d",
			schemaVersion, RootSchemaVersion, signedenvelope.RootSchemaVersionHybrid)
	}
	if err != nil {
		return TrustRoot{}, err
	}
	return TrustRoot{threshold: root.Threshold, keys: root.Keys, mldsa: root.MLDSA}, nil
}

func (root TrustRoot) envelopeRoot() signedenvelope.Root {
	return signedenvelope.Root{Threshold: root.threshold, Keys: root.keys, MLDSA: root.mldsa}
}

func (root TrustRoot) Hybrid() bool { return len(root.mldsa) != 0 }

func (root TrustRoot) StorePath(path string) string {
	if !root.Hybrid() {
		return path
	}
	return strings.TrimSuffix(path, ".json") + ".v2.json"
}

func MLDSAMu(payload []byte, root TrustRoot) map[string][]byte {
	mus := make(map[string][]byte, len(root.mldsa))
	for id, key := range root.mldsa {
		mus[id] = envelopeConfig.MLDSAMu(payload, key)
	}
	return mus
}

func EncodeHybridTrustRoot(threshold int, keys map[string]ed25519.PublicKey, mldsaKeys map[string]*mldsa.PublicKey) (string, error) {
	return encodeTrustRoot(encodedHybridTrustRoot{
		SchemaVersion: signedenvelope.RootSchemaVersionHybrid, Threshold: threshold,
		Keys: signedenvelope.EncodeHybridKeys(signedenvelope.Root{Keys: keys, MLDSA: mldsaKeys}),
	})
}

func EncodeTrustRoot(threshold int, keys map[string]ed25519.PublicKey) (string, error) {
	return encodeTrustRoot(encodedTrustRoot{SchemaVersion: RootSchemaVersion, Threshold: threshold, Keys: signedenvelope.EncodeKeys(keys)})
}

func encodeTrustRoot(document any) (string, error) {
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

func SignatureMessage(payload []byte) []byte {
	return envelopeConfig.Message(payload)
}

func ValidatePayload(payload []byte, now time.Time) (Bundle, error) {
	bundle, _, _, err := parseBundle(payload, now.UTC())
	return bundle, err
}

func DecodeDefinition(raw []byte) (Definition, error) {
	var definition Definition
	if err := strictjson.Decode(raw, &definition, MaxDefinitionBytes, 16); err != nil {
		return Definition{}, fmt.Errorf("decode model definition: %w", err)
	}
	if err := ValidateDefinition(definition); err != nil {
		return Definition{}, err
	}
	return definition, nil
}

func ValidateDefinition(definition Definition) error {
	_, err := compileDefinitions([]Definition{definition})
	return err
}

func ResolveDefinition(definition Definition, identity Identity) (Selection, bool, error) {
	compiled, err := compileDefinitions([]Definition{definition})
	if err != nil {
		return Selection{}, false, err
	}
	if !compiled[0].matches(identity) {
		return Selection{}, false, nil
	}
	return selectionFor(definition, "offline-fixture"), true, nil
}

type PrivateSigner = signedenvelope.PrivateSigner

// ADR-0104
func Sign(payload []byte, signers []PrivateSigner, now time.Time, root TrustRoot) ([]byte, error) {
	if _, err := ValidatePayload(payload, now); err != nil {
		return nil, err
	}
	if err := envelopeConfig.Usable(root.envelopeRoot()); err != nil {
		return nil, err
	}
	signatures, err := envelopeConfig.SignWith(payload, signers, root.envelopeRoot())
	if err != nil {
		return nil, err
	}
	return envelopeConfig.Marshal(payload, signatures, root.envelopeRoot())
}

// ADR-0104
func Assemble(payload []byte, signatures []Signature, now time.Time, root TrustRoot) ([]byte, error) {
	if err := envelopeConfig.Usable(root.envelopeRoot()); err != nil {
		return nil, err
	}
	if _, err := ValidatePayload(payload, now); err != nil {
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
	payload, err := envelopeConfig.Open(raw, root.envelopeRoot())
	if err != nil {
		return nil, err
	}
	bundle, expiresAt, definitions, err := parseBundle(payload, now)
	if err != nil {
		return nil, err
	}
	envelopeDigest, payloadDigest := signedenvelope.Digests(raw, payload)
	return &Verified{
		Bundle: bundle, EnvelopeDigest: envelopeDigest,
		PayloadDigest: payloadDigest, expiresAt: expiresAt, definitions: definitions,
		index: newDefinitionIndex(definitions),
	}, nil
}

func parseBundle(payload []byte, now time.Time) (Bundle, time.Time, []compiledDefinition, error) {
	var bundle Bundle
	if err := strictjson.Decode(payload, &bundle, maxPayloadBytes, 16); err != nil {
		return Bundle{}, time.Time{}, nil, fmt.Errorf("decode model definition payload: %w", err)
	}
	if bundle.SchemaVersion != BundleSchemaVersion {
		return Bundle{}, time.Time{}, nil, fmt.Errorf("bundle schema_version = %d, want %d", bundle.SchemaVersion, BundleSchemaVersion)
	}
	if bundle.Sequence == 0 || !versionPattern.MatchString(bundle.Version) {
		return Bundle{}, time.Time{}, nil, errors.New("bundle requires a positive sequence and valid version")
	}
	if bundle.Purpose != "" && bundle.Purpose != PurposeShadow {
		return Bundle{}, time.Time{}, nil, errors.New("bundle purpose is unknown")
	}
	issuedAt, err := time.Parse(time.RFC3339, bundle.IssuedAt)
	if err != nil {
		return Bundle{}, time.Time{}, nil, errors.New("bundle issued_at must be RFC3339")
	}
	expiresAt, err := time.Parse(time.RFC3339, bundle.ExpiresAt)
	if err != nil {
		return Bundle{}, time.Time{}, nil, errors.New("bundle expires_at must be RFC3339")
	}
	if issuedAt.After(now.Add(maxClockSkew)) {
		return Bundle{}, time.Time{}, nil, errors.New("bundle issued_at is too far in the future")
	}
	if !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > maxBundleLifetime {
		return Bundle{}, time.Time{}, nil, fmt.Errorf("bundle lifetime must be positive and at most %s", maxBundleLifetime)
	}
	if !expiresAt.After(now) {
		return Bundle{}, time.Time{}, nil, ErrExpired
	}
	if len(bundle.Definitions) > maxDefinitions {
		return Bundle{}, time.Time{}, nil, fmt.Errorf("bundle exceeds %d definitions", maxDefinitions)
	}
	if bundle.Definitions == nil {
		return Bundle{}, time.Time{}, nil, errors.New("bundle definitions must be an array")
	}
	compiled, err := compileDefinitions(bundle.Definitions)
	if err != nil {
		return Bundle{}, time.Time{}, nil, err
	}
	return bundle, expiresAt.UTC(), compiled, nil
}

func compileDefinitions(definitions []Definition) ([]compiledDefinition, error) {
	seen := make(map[string]struct{}, len(definitions))
	compiled := make([]compiledDefinition, 0, len(definitions))
	for i, definition := range definitions {
		if !idPattern.MatchString(definition.ID) {
			return nil, fmt.Errorf("definitions[%d] has invalid id", i)
		}
		if _, exists := seen[definition.ID]; exists {
			return nil, fmt.Errorf("duplicate definition id %q", definition.ID)
		}
		seen[definition.ID] = struct{}{}
		if strings.TrimSpace(definition.Manufacturer) == "" || len(definition.Manufacturer) > 100 {
			return nil, fmt.Errorf("definitions[%d] requires a bounded manufacturer", i)
		}
		if definition.Priority < minPriority || definition.Priority > maxPriority {
			return nil, fmt.Errorf("definitions[%d] priority is outside %d..%d", i, minPriority, maxPriority)
		}
		if definition.SysObjectIDPrefix != "" && !oidPattern.MatchString(strings.TrimPrefix(definition.SysObjectIDPrefix, ".")) {
			return nil, fmt.Errorf("definitions[%d] has invalid sys_object_id_prefix", i)
		}
		model, err := compilePattern(definition.ModelPattern, "model_pattern", i)
		if err != nil {
			return nil, err
		}
		firmware, err := compilePattern(definition.FirmwarePattern, "firmware_pattern", i)
		if err != nil {
			return nil, err
		}
		sysDescr, err := compilePattern(definition.SysDescrPattern, "sys_descr_pattern", i)
		if err != nil {
			return nil, err
		}
		if !validCounterStrategy(definition.CounterStrategy) {
			return nil, fmt.Errorf("definitions[%d] has unsupported counter_strategy", i)
		}
		if err := validateCounterSemantics(definition, i); err != nil {
			return nil, err
		}
		if !validTonerStrategy(definition.TonerStrategy) {
			return nil, fmt.Errorf("definitions[%d] has unsupported toner_strategy", i)
		}
		if !validErrorStrategy(definition.ErrorStrategy) {
			return nil, fmt.Errorf("definitions[%d] has unsupported error_strategy", i)
		}
		if err := validateScalarCollectors(definition, i); err != nil {
			return nil, err
		}
		if err := validateTonerSemantics(definition, i); err != nil {
			return nil, err
		}
		compiled = append(compiled, compiledDefinition{definition: definition, model: model, firmware: firmware, sysDescr: sysDescr})
	}
	return compiled, nil
}

func compilePattern(pattern, field string, index int) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, nil
	}
	if len(pattern) > maxPatternBytes {
		return nil, fmt.Errorf("definitions[%d] %s exceeds %d bytes", index, field, maxPatternBytes)
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("definitions[%d] has invalid %s: %w", index, field, err)
	}
	return compiled, nil
}

func validCounterStrategy(strategy string) bool {
	switch strategy {
	case "builtin:auto", "builtin:standard", "builtin:ricoh", "builtin:kyocera", "builtin:hp",
		"builtin:canon", "builtin:konica-minolta", "builtin:xerox", "builtin:lexmark",
		"builtin:sharp", "builtin:brother", "builtin:oki", "builtin:pantum", "builtin:epson",
		CounterStrategyScalarV1, CounterStrategyIndexedV1:
		return true
	default:
		return false
	}
}

func validTonerStrategy(strategy string) bool {
	switch strategy {
	case "builtin:auto", "builtin:standard", "builtin:ricoh", "builtin:brother", "builtin:oki", "builtin:pantum",
		"builtin:konica-minolta",
		TonerStrategyScalarV1, TonerStrategyScalarV2, TonerStrategyIndexedV1:
		return true
	default:
		return false
	}
}

func validErrorStrategy(strategy string) bool {
	switch strategy {
	case "builtin:standard", ErrorStrategyScalarV1, ErrorStrategyIndexedV1:
		return true
	default:
		return false
	}
}

// ADR-0104
func (verified *Verified) Resolve(identity Identity) (Selection, bool, error) {
	bestPriority := minPriority - 1
	var matched *Definition
	for _, i := range verified.index.candidates(identity.Manufacturer) {
		candidate := &verified.definitions[i]
		if !candidate.matches(identity) || candidate.definition.Priority < bestPriority {
			continue
		}
		if candidate.definition.Priority == bestPriority {
			return Selection{}, false, fmt.Errorf("ambiguous model definitions %q and %q", matched.ID, candidate.definition.ID)
		}
		definition := candidate.definition
		matched = &definition
		bestPriority = definition.Priority
	}
	if matched == nil {
		return Selection{}, false, nil
	}
	selection := selectionFor(*matched, "remote:"+verified.Bundle.Version)
	selection.BundleVersion = verified.Bundle.Version
	return selection, true, nil
}

func selectionFor(definition Definition, version string) Selection {
	return Selection{
		DefinitionID: definition.ID, DefinitionVersion: version + ":" + definition.ID,
		CounterStrategy: definition.CounterStrategy, TotalIsMono: definition.TotalIsMono,
		TonerStrategy: definition.TonerStrategy,
		ErrorStrategy: definition.ErrorStrategy, SerialOIDs: append([]string(nil), definition.SerialOIDs...),
		ScalarCounter:  cloneScalarCounter(definition.ScalarCounter),
		IndexedCounter: cloneIndexedCounter(definition.IndexedCounter),
		ScalarToners:   cloneScalarToners(definition.ScalarToners), IndexedToner: cloneIndexedToner(definition.IndexedToner),
		ScalarErrors: cloneScalarErrors(definition.ScalarErrors), IndexedError: cloneIndexedError(definition.IndexedError),
	}
}

func (compiled compiledDefinition) matches(identity Identity) bool {
	definition := compiled.definition
	if definition.Manufacturer != "*" &&
		!strings.EqualFold(strings.TrimSpace(identity.Manufacturer), strings.TrimSpace(definition.Manufacturer)) {
		return false
	}
	if compiled.model != nil && !compiled.model.MatchString(identity.Model) {
		return false
	}
	firmwareText := identity.Firmware
	if firmwareText == "" {
		firmwareText = identity.SysDescr
	}
	if compiled.firmware != nil && !compiled.firmware.MatchString(firmwareText) {
		return false
	}
	if compiled.sysDescr != nil && !compiled.sysDescr.MatchString(identity.SysDescr) {
		return false
	}
	if definition.SysObjectIDPrefix != "" {
		identityOID := strings.TrimPrefix(identity.SysObjectID, ".")
		prefix := strings.TrimPrefix(definition.SysObjectIDPrefix, ".")
		if identityOID != prefix && !strings.HasPrefix(identityOID, prefix+".") {
			return false
		}
	}
	return true
}

func (verified *Verified) Expired(now time.Time) bool { return !verified.expiresAt.After(now) }
