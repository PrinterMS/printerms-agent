package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ADR-0119
func Decode(raw []byte, out any, maxBytes, maxDepth int) error {
	if len(raw) > maxBytes {
		return fmt.Errorf("JSON exceeds %d bytes", maxBytes)
	}
	if !utf8.Valid(raw) {
		return errors.New("JSON is not valid UTF-8")
	}
	if err := rejectDuplicateKeys(raw, maxDepth); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("decode JSON: %w", err)
	}
	return requireEOF(decoder)
}

func rejectDuplicateKeys(raw []byte, maxDepth int) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := readValue(decoder, 0, maxDepth); err != nil {
		return fmt.Errorf("validate JSON structure: %w", err)
	}
	return requireEOF(decoder)
}

// ADR-0119
func readValue(decoder *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return fmt.Errorf("JSON nesting exceeds %d levels", maxDepth)
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			if keyErr != nil {
				return keyErr
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			folded := foldKey(key)
			if _, exists := seen[folded]; exists {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[folded] = struct{}{}
			if err := readValue(decoder, depth+1, maxDepth); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := readValue(decoder, depth+1, maxDepth); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return fmt.Errorf("unexpected delimiter %q", delimiter)
	}
}

// ADR-0119
func foldKey(key string) string {
	return strings.Map(func(r rune) rune {
		smallest := r
		for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
			smallest = min(smallest, folded)
		}
		return smallest
	}, key)
}

func requireEOF(decoder *json.Decoder) error {
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("JSON contains trailing document")
		}
		return fmt.Errorf("decode trailing JSON: %w", err)
	}
	return nil
}
