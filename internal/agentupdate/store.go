package agentupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

type highWaterState struct {
	Sequence uint64 `json:"sequence"`
	Digest   string `json:"digest"`
}

// ADR-0095
type Store struct {
	path             string
	statePath        string
	ed25519StatePath string
	root             TrustRoot
	now              func() time.Time

	mu        sync.RWMutex
	loaded    bool
	highWater highWaterState
	current   *Verified
}

func NewStore(path string, root TrustRoot, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	store := &Store{path: root.ManifestPath(path), root: root, now: now}
	store.statePath = store.path + ".state"
	if root.Hybrid() {
		store.ed25519StatePath = path + ".state"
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

func (store *Store) Load() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	state, err := loadHighWater(store.statePath)
	if err != nil {
		return err
	}
	if state.Sequence == 0 && store.ed25519StatePath != "" {
		floor, floorErr := loadHighWater(store.ed25519StatePath)
		if floorErr != nil {
			return fmt.Errorf("read Ed25519-only update high-water floor: %w", floorErr)
		}
		state = highWaterState{Sequence: floor.Sequence}
	}
	store.loaded = true
	store.highWater = state
	raw, err := os.ReadFile(store.path) //nolint:gosec // fixed private path selected by the agent
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read persisted update manifest: %w", err)
	}
	verified, err := Verify(raw, store.root, store.now().UTC())
	if err != nil {
		return fmt.Errorf("verify persisted update manifest: %w", err)
	}
	if err := store.accept(verified); err != nil {
		return err
	}
	if verified.Manifest.Sequence > store.highWater.Sequence || (store.highWater.Digest == "" && store.highWater.Sequence != 0) {
		state = highWaterState{Sequence: verified.Manifest.Sequence, Digest: store.digest(verified)}
		if err := atomicWriteJSON(store.statePath, state); err != nil {
			return fmt.Errorf("repair update high-water state: %w", err)
		}
		store.highWater = state
	}
	store.current = verified
	return nil
}

func (store *Store) Install(raw []byte) (bool, error) {
	verified, err := Verify(raw, store.root, store.now().UTC())
	if err != nil {
		return false, err
	}
	return store.installVerified(raw, verified)
}

// ADR-0095
func (store *Store) InstallAssigned(raw []byte, targetVersion string, manifestSequence uint64) (bool, error) {
	verified, err := Verify(raw, store.root, store.now().UTC())
	if err != nil {
		return false, err
	}
	if verified.Manifest.Version != targetVersion || verified.Manifest.Sequence != manifestSequence {
		return false, fmt.Errorf(
			"signed update manifest does not match assignment: got version %q sequence %d, want %q sequence %d",
			verified.Manifest.Version, verified.Manifest.Sequence, targetVersion, manifestSequence,
		)
	}
	return store.installVerified(raw, verified)
}

func (store *Store) installVerified(raw []byte, verified *Verified) (bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if !store.loaded {
		return false, errors.New("agent update store must be loaded before install")
	}
	if store.current != nil && store.current.EnvelopeDigest == verified.EnvelopeDigest {
		return false, nil
	}
	if err := store.accept(verified); err != nil {
		return false, err
	}
	if err := atomicfile.WritePrivate(store.path, raw); err != nil {
		return false, fmt.Errorf("persist update manifest: %w", err)
	}
	state := highWaterState{Sequence: verified.Manifest.Sequence, Digest: store.digest(verified)}
	if err := atomicWriteJSON(store.statePath, state); err != nil {
		return false, fmt.Errorf("persist update high-water state: %w", err)
	}
	store.highWater = state
	store.current = verified
	return true, nil
}

func (store *Store) accept(verified *Verified) error {
	sequence := verified.Manifest.Sequence
	switch {
	case sequence < store.highWater.Sequence:
		return fmt.Errorf("%w: current %d, received %d", ErrRollback, store.highWater.Sequence, sequence)
	case sequence == store.highWater.Sequence && sequence != 0 && store.highWater.Digest != "" && store.digest(verified) != store.highWater.Digest:
		return fmt.Errorf("%w at sequence %d", ErrEquivocation, sequence)
	case sequence > store.highWater.Sequence && sequence-store.highWater.Sequence > maxSequenceAdvance:
		return fmt.Errorf("%w: %d -> %d", ErrSequenceJump, store.highWater.Sequence, sequence)
	default:
		return nil
	}
}

func (store *Store) Current() *Verified {
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.current == nil || store.current.Expired(store.now().UTC()) {
		return nil
	}
	current := *store.current
	current.Manifest.Artifacts = append([]Artifact(nil), store.current.Manifest.Artifacts...)
	return &current
}

func loadHighWater(path string) (highWaterState, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // fixed private path selected by the agent
	if errors.Is(err, os.ErrNotExist) {
		return highWaterState{}, nil
	}
	if err != nil {
		return highWaterState{}, fmt.Errorf("read update high-water state: %w", err)
	}
	var state highWaterState
	if err := strictjson.Decode(raw, &state, 4096, 4); err != nil {
		return highWaterState{}, fmt.Errorf("decode update high-water state: %w", err)
	}
	if state.Sequence == 0 || !digestPattern.MatchString(state.Digest) {
		return highWaterState{}, errors.New("update high-water state is invalid")
	}
	return state, nil
}

func atomicWriteJSON(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return atomicfile.WritePrivate(path, raw)
}
