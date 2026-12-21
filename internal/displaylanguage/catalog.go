package displaylanguage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

var formatParameters = regexp.MustCompile(`%[dswv]`)
var namedParameters = regexp.MustCompile(`\{[a-zA-Z]+\}`)

func MustLoadCatalog[T any](files fs.FS, prefix string) map[Language]T {
	catalog, err := loadCatalog[T](files, prefix, Supported())
	if err != nil {
		panic(err)
	}
	return catalog
}

func loadCatalog[T any](files fs.FS, prefix string, languages []Language) (map[Language]T, error) {
	catalog := make(map[Language]T, len(languages))
	for _, language := range languages {
		contents, err := fs.ReadFile(files, prefix+"."+string(language)+".json")
		if err != nil {
			return nil, fmt.Errorf("read %s catalogue %q: %w", prefix, language, err)
		}
		messages, err := decodeMessages[T](contents)
		if err != nil {
			return nil, fmt.Errorf("decode %s catalogue %q: %w", prefix, language, err)
		}
		catalog[language] = messages
	}
	if err := validateCatalog(catalog); err != nil {
		return nil, fmt.Errorf("invalid %s catalogue: %w", prefix, err)
	}
	return catalog, nil
}

func decodeMessages[T any](contents []byte) (T, error) {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var messages T
	if err := decoder.Decode(&messages); err != nil {
		return messages, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return messages, errors.New("unexpected trailing catalogue content")
	}
	return messages, nil
}

func validateCatalog[T any](catalog map[Language]T) error {
	baseline, exists := catalog[Hungarian]
	if !exists || reflect.TypeFor[T]().Kind() != reflect.Struct {
		return errors.New("missing legacy catalogue or invalid message type")
	}
	source := reflect.ValueOf(baseline)
	for language, messages := range catalog {
		target := reflect.ValueOf(messages)
		for index := range source.NumField() {
			field := source.Type().Field(index).Name
			sourceText, targetText := source.Field(index), target.Field(index)
			if sourceText.Kind() != reflect.String || strings.TrimSpace(sourceText.String()) == "" || strings.TrimSpace(targetText.String()) == "" {
				return fmt.Errorf("empty message %q for %q", field, language)
			}
			if !matchingMessageParameters(sourceText.String(), targetText.String(), field) {
				return fmt.Errorf("different format parameters in %q for %q", field, language)
			}
		}
	}
	return nil
}

func matchingMessageParameters(source, target, field string) bool {
	if !slices.Equal(formatParameters.FindAllString(source, -1), formatParameters.FindAllString(target, -1)) {
		return false
	}
	parameters := func(text string) []string {
		text = strings.ReplaceAll(text, "{quotedItem}", "{item}")
		if field == "NativeCommand" || field == "WindowsCommand" || field == "ContainerCommand" {
			text = strings.ReplaceAll(text, "{language}", "")
		}
		values := namedParameters.FindAllString(text, -1)
		slices.Sort(values)
		return values
	}
	return slices.Equal(parameters(source), parameters(target))
}
