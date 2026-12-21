package boundary

import (
	"encoding/json"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"
)

const vocabularyVectorsPath = "testdata/vocabulary-vectors.json"

var updateVocabularyVectors = flag.Bool("update-vocabulary-vectors", false, "rewrite "+vocabularyVectorsPath+" from the word rule")

type vocabularyVector struct {
	In    string `json:"in"`
	Clear bool   `json:"clear"`
}

func vocabularyInputs() []string {
	inputs := []string{
		"", "#", " - / ", "Total", "TOTAL black", "Black & White", "Zählerstand gesamt", "Za\u0308hlerstand gesamt",
		"Schwarz/Weiß", "Toner #", "Tray 2 A4 11x17 100 %", "SRA3 10x15cm B5", "Total 5 mm 12 KB", "Total 12345",
		"Total 123456", "Total ١٢٣", "Kovács Péter", "Toner Kovács", "SALES-01 Total", "Egyéb funkció(k)",
		"Bypass Tray", "RICOH", "Letter Legal A3", "Total 99999 99999", "Copy: Black", "Print (Color)",
	}
	for _, word := range VocabularyWords() {
		inputs = append(inputs, word, strings.ToUpper(word), word+" 12345", word+" 123456", "Kovács "+word)
	}
	slices.Sort(inputs)
	return slices.Compact(inputs)
}

func TestVocabularyVectorsFollowTheWordRule(t *testing.T) {
	if *updateVocabularyVectors {
		var vectors []vocabularyVector
		for _, in := range vocabularyInputs() {
			vectors = append(vectors, vocabularyVector{In: in, Clear: InVocabulary(in)})
		}
		data, err := json.MarshalIndent(vectors, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vocabularyVectorsPath, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(vocabularyVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var vectors []vocabularyVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	inputs := make([]string, 0, len(vectors))
	for _, v := range vectors {
		inputs = append(inputs, v.In)
		if got := InVocabulary(v.In); got != v.Clear {
			t.Errorf("InVocabulary(%q) = %v, the vector says %v; rerun with -update-vocabulary-vectors if the rule changed on purpose", v.In, got, v.Clear)
		}
	}
	if !slices.Equal(inputs, vocabularyInputs()) {
		t.Errorf("%s does not cover the current word list; rerun with -update-vocabulary-vectors", vocabularyVectorsPath)
	}
}
