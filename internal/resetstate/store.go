package resetstate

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
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	maxStateBytes       = 4 << 20
	maxBaselines        = 16384
	maxIdentityKeyBytes = 512
)

const (
	UnitImpressions = "impressions"
	UnitSheets      = "sheets"
)

type Baseline struct {
	Total    int64  `json:"total"`
	Unit     string `json:"unit,omitempty"`
	WrapBits uint8  `json:"wrap_bits,omitempty"`
}

type SaveWarning struct {
	err error
}

func (warning *SaveWarning) Error() string { return warning.err.Error() }
func (warning *SaveWarning) Unwrap() error { return warning.err }

type Store struct {
	path string
}

func NewStore(path string) *Store {
	return &Store{path: path}
}

func (store *Store) Load() (map[string]Baseline, error) {
	raw, err := atomicfile.ReadBounded(store.path, maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Baseline{}, nil
	}
	if err != nil {
		return map[string]Baseline{}, fmt.Errorf("read reset baselines: %w", err)
	}
	encoded := map[string]json.RawMessage{}
	if err := strictjson.Decode(raw, &encoded, maxStateBytes, 6); err != nil {
		return map[string]Baseline{}, fmt.Errorf("decode reset baselines: %w", err)
	}
	decoded := make(map[string]Baseline, len(encoded))
	for key, value := range encoded {
		var bareTotal int64
		if err := json.Unmarshal(value, &bareTotal); err == nil {
			decoded[key] = Baseline{Total: bareTotal}
			continue
		}
		var baseline Baseline
		if err := strictjson.Decode(value, &baseline, len(value), 3); err != nil {
			return map[string]Baseline{}, fmt.Errorf("decode reset baseline %q: %w", key, err)
		}
		decoded[key] = baseline
	}
	if len(decoded) > maxBaselines {
		return map[string]Baseline{}, fmt.Errorf("reset baseline state contains %d entries, maximum is %d", len(decoded), maxBaselines)
	}
	valid, warnings := validateBaselines(decoded)
	return valid, errors.Join(warnings...)
}

func (store *Store) Save(baselines map[string]Baseline) error {
	if len(baselines) > maxBaselines {
		return fmt.Errorf("cannot persist %d reset baselines, maximum is %d", len(baselines), maxBaselines)
	}
	valid, warnings := validateBaselines(baselines)
	if len(baselines) > 0 && len(valid) == 0 {
		return errors.Join(warnings...)
	}
	raw, err := json.Marshal(valid)
	if err != nil {
		return fmt.Errorf("marshal reset baselines: %w", err)
	}
	if len(raw) > maxStateBytes {
		return fmt.Errorf("reset baseline state exceeds %d bytes", maxStateBytes)
	}
	if err := atomicfile.WritePrivate(store.path, raw); err != nil {
		return fmt.Errorf("persist reset baselines: %w", err)
	}
	if warning := errors.Join(warnings...); warning != nil {
		return &SaveWarning{err: warning}
	}
	return nil
}

func validateBaselines(baselines map[string]Baseline) (map[string]Baseline, []error) {
	keys := make([]string, 0, len(baselines))
	for key := range baselines {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	valid := make(map[string]Baseline, len(baselines))
	var warnings []error
	for index, key := range keys {
		baseline := baselines[key]
		if err := validateIdentityKey(key); err != nil {
			warnings = append(warnings, fmt.Errorf("reset baseline entry %d rejected: %w", index, err))
			continue
		}
		if baseline.Total < 0 {
			warnings = append(warnings, fmt.Errorf("reset baseline entry %d rejected: total is negative", index))
			continue
		}
		if baseline.Unit != "" && baseline.Unit != UnitImpressions && baseline.Unit != UnitSheets {
			warnings = append(warnings, fmt.Errorf("reset baseline entry %d rejected: unit is invalid", index))
			continue
		}
		if baseline.WrapBits != 0 && baseline.WrapBits != 32 {
			warnings = append(warnings, fmt.Errorf("reset baseline entry %d rejected: wrap width is invalid", index))
			continue
		}
		valid[key] = baseline
	}
	return valid, warnings
}

func validateIdentityKey(key string) error {
	if key == "" {
		return errors.New("identity key is empty")
	}
	if !utf8.ValidString(key) {
		return errors.New("identity key is not valid UTF-8")
	}
	if len(key) > maxIdentityKeyBytes {
		return fmt.Errorf("identity key exceeds %d bytes", maxIdentityKeyBytes)
	}
	separatorCount := strings.Count(key, "\x00")
	if separatorCount > 1 {
		return errors.New("identity key contains multiple separators")
	}
	if separatorCount == 1 && strings.HasSuffix(key, "\x00") {
		return errors.New("identity key has an empty serial")
	}
	for _, character := range key {
		if character != 0 && unicode.IsControl(character) {
			return errors.New("identity key contains a control character")
		}
	}
	return nil
}
