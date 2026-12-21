package meterstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
)

const (
	maxStateBytes       = 4 << 20
	maxEntries          = 16384
	maxIdentityKeyBytes = 512
	maxFieldBytes       = 160
)

const (
	TotalStandard = "standard"
	TotalVendor   = "vendor"
	TotalIPP      = "ipp"
)

// ADR-0071
type Memory struct {
	Rule        string `json:"rule"`
	Split       bool   `json:"split,omitempty"`
	Color       bool   `json:"color,omitempty"`
	TotalSource string `json:"total_source,omitempty"`
	ScanSource  string `json:"scan_source,omitempty"`
}

// ADR-0071
type Store struct {
	path string
}

func NewStore(path string) *Store { return &Store{path: path} }

// ADR-0071
func (store *Store) Load() (map[string]Memory, error) {
	raw, err := atomicfile.ReadBounded(store.path, maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Memory{}, nil
	}
	if err != nil {
		return map[string]Memory{}, fmt.Errorf("read meter memory: %w", err)
	}
	decoded := map[string]Memory{}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return map[string]Memory{}, fmt.Errorf("decode meter memory: %w", err)
	}
	if len(decoded) > maxEntries {
		return map[string]Memory{}, fmt.Errorf("meter memory contains %d entries, maximum is %d", len(decoded), maxEntries)
	}
	valid, warnings := validate(decoded)
	return valid, errors.Join(warnings...)
}

func (store *Store) Save(memory map[string]Memory) error {
	if len(memory) > maxEntries {
		return fmt.Errorf("cannot persist %d meter memories, maximum is %d", len(memory), maxEntries)
	}
	valid, warnings := validate(memory)
	if len(memory) > 0 && len(valid) == 0 {
		return errors.Join(warnings...)
	}
	raw, err := json.Marshal(valid)
	if err != nil {
		return fmt.Errorf("marshal meter memory: %w", err)
	}
	if len(raw) > maxStateBytes {
		return fmt.Errorf("meter memory exceeds %d bytes", maxStateBytes)
	}
	if err := atomicfile.WritePrivate(store.path, raw); err != nil {
		return fmt.Errorf("persist meter memory: %w", err)
	}
	return errors.Join(warnings...)
}

func validate(memory map[string]Memory) (map[string]Memory, []error) {
	keys := make([]string, 0, len(memory))
	for key := range memory {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	valid := make(map[string]Memory, len(memory))
	var warnings []error
	for index, key := range keys {
		entry := memory[key]
		if err := validateEntry(key, entry); err != nil {
			warnings = append(warnings, fmt.Errorf("meter memory entry %d rejected: %w", index, err))
			continue
		}
		valid[key] = entry
	}
	return valid, warnings
}

func validateEntry(key string, entry Memory) error {
	if key == "" || !utf8.ValidString(key) || len(key) > maxIdentityKeyBytes || strings.Count(key, "\x00") > 1 {
		return errors.New("identity key is invalid")
	}
	for _, character := range key {
		if character != 0 && unicode.IsControl(character) {
			return errors.New("identity key contains a control character")
		}
	}
	switch entry.TotalSource {
	case "", TotalStandard, TotalVendor, TotalIPP:
	default:
		return errors.New("total source is invalid")
	}
	for _, field := range []string{entry.Rule, entry.ScanSource} {
		if !utf8.ValidString(field) || len(field) > maxFieldBytes {
			return errors.New("field is invalid")
		}
	}
	return nil
}
