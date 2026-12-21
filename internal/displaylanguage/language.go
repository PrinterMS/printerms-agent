package displaylanguage

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
)

type Language string

const (
	Hungarian Language = "hu"
	English   Language = "en"
)

type Metadata struct {
	Name   string `json:"name"`
	Region string `json:"region"`
}

//go:embed languages.json
var languageJSON []byte
var codePattern = regexp.MustCompile(`^[a-z]{2}$`)
var regionPattern = regexp.MustCompile(`^[a-z]{2}-[A-Z]{2}$`)
var languages = loadLanguages(languageJSON)

func loadLanguages(contents []byte) map[Language]Metadata {
	var registry map[Language]Metadata
	if err := json.Unmarshal(contents, &registry); err != nil {
		panic(fmt.Errorf("invalid agent languages: %w", err))
	}
	if _, exists := registry[Hungarian]; !exists {
		panic("missing legacy agent language")
	}
	for language, metadata := range registry {
		if !codePattern.MatchString(string(language)) || strings.TrimSpace(metadata.Name) == "" || !regionPattern.MatchString(metadata.Region) {
			panic("invalid agent language metadata")
		}
	}
	return registry
}

func Supported() []Language {
	supported := make([]Language, 0, len(languages))
	for language := range languages {
		if language != Hungarian {
			supported = append(supported, language)
		}
	}
	slices.Sort(supported)
	return append([]Language{Hungarian}, supported...)
}

func Name(language Language) string { return languages[language].Name }

func Next(language Language) Language {
	supported := Supported()
	for index, candidate := range supported {
		if language == candidate {
			return supported[(index+1)%len(supported)]
		}
	}
	return Hungarian
}

func Parse(value string) (Language, error) {
	if value == "" {
		return Hungarian, nil
	}
	if _, supported := languages[Language(value)]; supported {
		return Language(value), nil
	}
	codes := make([]string, 0, len(languages))
	for _, language := range Supported() {
		codes = append(codes, string(language))
	}
	return Hungarian, fmt.Errorf("unsupported display language; use %s", strings.Join(codes, " or "))
}

func Current() Language {
	language, _ := Parse(os.Getenv("PRINTERMS_LANGUAGE"))
	return language
}
