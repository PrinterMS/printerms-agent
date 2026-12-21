package boundary

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

//go:embed vocabulary.txt
var vocabularyText string

var (
	vocabulary     = loadVocabulary(vocabularyText)
	sizeCode       = regexp.MustCompile(`^([ab][0-9]{1,2}|sra[0-9]|[0-9]{1,2}x[0-9]{1,2}(cm|mm|in)?)$`)
	unitWords      = map[string]bool{"mm": true, "cm": true, "m": true, "m2": true, "ft": true, "pt": true, "min": true, "sec": true, "kb": true, "mb": true, "gb": true}
	foldRunes      = map[rune]string{'ß': "ss", 'ø': "o", 'Ø': "o", 'ł': "l", 'Ł': "l", 'æ': "ae", 'Æ': "ae", 'œ': "oe", 'Œ': "oe", 'đ': "d", 'Đ': "d", 'ı': "i"}
	maxNumberDigit = 5
)

func loadVocabulary(text string) map[string]bool {
	words := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			words[line] = true
		}
	}
	return words
}

func VocabularyWords() []string {
	return strings.Fields(vocabularyText)
}

func VocabularyDigest() string {
	sum := sha256.Sum256([]byte(vocabularyText))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func FoldWords(s string) []string {
	var b strings.Builder
	for _, r := range norm.NFD.String(s) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if f, ok := foldRunes[r]; ok {
			b.WriteString(f)
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToLower(r))
			continue
		}
		b.WriteByte(' ')
	}
	return strings.Fields(b.String())
}

// ADR-0646
func InVocabulary(s string) bool {
	words := FoldWords(s)
	if len(words) == 0 {
		return false
	}
	for _, word := range words {
		if !vocabularyWord(word) {
			return false
		}
	}
	return true
}

func vocabularyWord(word string) bool {
	if vocabulary[word] || unitWords[word] || sizeCode.MatchString(word) {
		return true
	}
	if len(word) > maxNumberDigit {
		return false
	}
	for _, r := range word {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
