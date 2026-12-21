package modeldefs

import (
	"slices"
	"strings"
	"testing"
)

func TestManufacturerKeyAgreesWithEqualFold(t *testing.T) {
	values := []string{"Ricoh", "RICOH", " ricoh ", "Kyocera", "Kyocera", "ſharp", "Sharp", "SHARP", "HP", "hp ", "Hewlett", "Ri\xffcoh", "Ri\xfecoh", "", "İ", "i"}
	for _, left := range values {
		for _, right := range values {
			want := strings.EqualFold(strings.TrimSpace(left), strings.TrimSpace(right))
			if got := manufacturerKey(left) == manufacturerKey(right); got != want {
				t.Errorf("manufacturerKey(%q) == manufacturerKey(%q) is %t, EqualFold says %t", left, right, got, want)
			}
		}
	}
}

func TestDefinitionIndexKeepsBundleOrder(t *testing.T) {
	definitions := []compiledDefinition{
		{definition: Definition{Manufacturer: "*"}},
		{definition: Definition{Manufacturer: "Ricoh"}},
		{definition: Definition{Manufacturer: "Canon"}},
		{definition: Definition{Manufacturer: "*"}},
		{definition: Definition{Manufacturer: "RICOH "}},
	}
	index := newDefinitionIndex(definitions)
	if got := index.candidates("ricoh"); !slices.Equal(got, []int{0, 1, 3, 4}) {
		t.Fatalf("candidates(ricoh) = %v", got)
	}
	if got := index.candidates("Brother"); !slices.Equal(got, []int{0, 3}) {
		t.Fatalf("candidates(Brother) = %v", got)
	}
}
