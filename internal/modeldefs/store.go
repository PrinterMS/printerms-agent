package modeldefs

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

type highWaterState struct {
	Sequence uint64 `json:"sequence"`
	Digest   string `json:"digest"`
}

// ADR-0104
type Store struct {
	path                 string
	statePath            string
	ed25519OnlyStatePath string
	root                 TrustRoot
	now                  func() time.Time
	purpose              string

	mu        sync.RWMutex
	loaded    bool
	highWater highWaterState
	current   *Verified
}

func NewStore(path string, root TrustRoot, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	store := &Store{path: root.StorePath(path), root: root, now: now}
	store.statePath = store.path + ".state"
	if root.Hybrid() {
		store.ed25519OnlyStatePath = path + ".state"
	}
	return store
}

func (store *Store) Hybrid() bool { return store.root.Hybrid() }

func (store *Store) digest(verified *Verified) string {
	if store.root.Hybrid() {
		return verified.PayloadDigest
	}
	return verified.EnvelopeDigest
}

// ADR-0104
func NewShadowStore(path string, root TrustRoot, now func() time.Time) *Store {
	store := NewStore(path, root, now)
	store.purpose = PurposeShadow
	return store
}

// ADR-0104
var ErrWrongPurpose = errors.New("model definition bundle purpose does not match this store")

func (store *Store) verify(raw []byte) (*Verified, error) {
	verified, err := Verify(raw, store.root, store.now().UTC())
	if err != nil {
		return nil, err
	}
	if verified.Bundle.Purpose != store.purpose {
		return nil, fmt.Errorf("%w: %q", ErrWrongPurpose, verified.Bundle.Purpose)
	}
	return verified, nil
}

// ADR-0104
func (store *Store) Load() error {
	store.mu.Lock()
	defer store.mu.Unlock()

	state, err := loadHighWater(store.statePath)
	if err != nil {
		return err
	}
	if state.Sequence == 0 && store.ed25519OnlyStatePath != "" {
		floor, floorErr := loadHighWater(store.ed25519OnlyStatePath)
		if floorErr != nil {
			return fmt.Errorf("read Ed25519-only model definition high-water floor: %w", floorErr)
		}
		state = highWaterState{Sequence: floor.Sequence}
	}
	store.loaded = true
	store.highWater = state
	raw, err := os.ReadFile(store.path) //nolint:gosec // fixed path under the configured agent data dir
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read persisted model definitions: %w", err)
	}
	verified, err := store.verify(raw)
	if err != nil {
		return fmt.Errorf("verify persisted model definitions: %w", err)
	}
	if err := store.acceptSequence(verified); err != nil {
		return err
	}
	if verified.Bundle.Sequence > store.highWater.Sequence || (store.highWater.Digest == "" && store.highWater.Sequence != 0) {
		state = highWaterState{Sequence: verified.Bundle.Sequence, Digest: store.digest(verified)}
		if err := writeHighWater(store.statePath, state); err != nil {
			return fmt.Errorf("repair model definition high-water state: %w", err)
		}
		store.highWater = state
	}
	store.current = verified
	return nil
}

// ADR-0104
func (store *Store) Install(raw []byte) (bool, error) {
	verified, err := store.verify(raw)
	if err != nil {
		return false, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if !store.loaded {
		return false, errors.New("model definition store must be loaded before install")
	}
	if store.current != nil && store.current.EnvelopeDigest == verified.EnvelopeDigest {
		return false, nil
	}
	if err := store.acceptSequence(verified); err != nil {
		return false, err
	}
	if err := atomicfile.WritePrivate(store.path, raw); err != nil {
		return false, fmt.Errorf("persist model definitions: %w", err)
	}
	state := highWaterState{Sequence: verified.Bundle.Sequence, Digest: store.digest(verified)}
	if err := writeHighWater(store.statePath, state); err != nil {
		return false, fmt.Errorf("persist model definition high-water state: %w", err)
	}
	store.highWater = state
	store.current = verified
	return true, nil
}

func (store *Store) acceptSequence(verified *Verified) error {
	sequence, highWater := verified.Bundle.Sequence, store.highWater
	switch {
	case sequence < highWater.Sequence:
		return fmt.Errorf("%w: current %d, received %d", ErrRollback, highWater.Sequence, sequence)
	case sequence == highWater.Sequence && highWater.Sequence != 0 &&
		highWater.Digest != "" && store.digest(verified) != highWater.Digest:
		return fmt.Errorf("%w at sequence %d", ErrEquivocation, sequence)
	case sequence > highWater.Sequence && sequence-highWater.Sequence > MaxSequenceAdvance:
		return fmt.Errorf("%w: %d -> %d", ErrSequenceJump, highWater.Sequence, sequence)
	default:
		return nil
	}
}

func (store *Store) Digest() string {
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.current == nil || store.current.Expired(store.now().UTC()) {
		return ""
	}
	return store.current.EnvelopeDigest
}

func (store *Store) Resolve(identity Identity) (Selection, bool, error) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.current == nil || store.current.Expired(store.now().UTC()) {
		return Selection{}, false, nil
	}
	return store.current.Resolve(identity)
}

func loadHighWater(path string) (highWaterState, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // fixed path under the configured agent data dir
	if errors.Is(err, os.ErrNotExist) {
		return highWaterState{}, nil
	}
	if err != nil {
		return highWaterState{}, fmt.Errorf("read model definition high-water state: %w", err)
	}
	var state highWaterState
	if err := strictjson.Decode(raw, &state, 4096, 4); err != nil {
		return highWaterState{}, fmt.Errorf("decode model definition high-water state: %w", err)
	}
	if state.Sequence == 0 || len(state.Digest) != 64 {
		return highWaterState{}, errors.New("model definition high-water state is invalid")
	}
	for _, character := range state.Digest {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return highWaterState{}, errors.New("model definition high-water digest is invalid")
		}
	}
	return state, nil
}

func writeHighWater(path string, state highWaterState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return atomicfile.WritePrivate(path, raw)
}
