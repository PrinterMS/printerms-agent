package deviceauth

import (
	"strings"
	"testing"
)

func TestMaskCodeKeepsOnlyTheFirstTwoCharacters(t *testing.T) {
	cases := map[string]string{
		"ABCD-EFGH": "AB**-****",
		"JEPT-2LIL": "JE**-****",
		"2345-6789": "23**-****",
	}
	for code, want := range cases {
		if got := MaskCode(code); got != want {
			t.Errorf("MaskCode(%q) = %q, want %q", code, got, want)
		}
	}
}

func TestMaskCodeNeverRevealsTheRestOfAnyInput(t *testing.T) {
	for _, code := range []string{"ABCD-EFGH", "ABCDEFGH", "ABCD", "ABCDEFGHIJKLMNOP", "abcd-efgh"} {
		got := MaskCode(code)
		if tail := code[2:]; strings.Contains(got, tail) || strings.Contains(got, code[3:]) {
			t.Errorf("MaskCode(%q) = %q, still contains the secret tail", code, got)
		}
	}
	for _, code := range []string{"", "A", "AB"} {
		_ = MaskCode(code)
	}
}
