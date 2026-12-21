package displaylanguage

import "testing"

func TestSupportedLanguagesCycleWithoutMutatingRegistry(t *testing.T) {
	supported := Supported()
	if len(supported) < 2 || supported[0] != Hungarian {
		t.Fatal(supported)
	}
	for index, language := range supported {
		if parsed, err := Parse(string(language)); err != nil || parsed != language || Name(language) == "" {
			t.Fatalf("language %q parsed=%q error=%v", language, parsed, err)
		}
		if next := Next(language); next != supported[(index+1)%len(supported)] {
			t.Fatalf("language %q next=%q", language, next)
		}
	}
	supported[0] = "invalid"
	if Supported()[0] != Hungarian || Next("invalid") != Hungarian {
		t.Fatal("caller mutated registry or unknown language lost the Hungarian default")
	}
}

func TestLanguageRegistryLoadsAdditionalLanguages(t *testing.T) {
	registry := loadLanguages([]byte(`{"hu":{"name":"Magyar","region":"hu-HU"},"en":{"name":"English","region":"en-GB"},"de":{"name":"Deutsch","region":"de-DE"}}`))
	if registry["de"].Name != "Deutsch" || registry["de"].Region != "de-DE" {
		t.Fatal(registry)
	}
}

func TestLanguageRegistryRejectsInvalidMetadata(t *testing.T) {
	for _, contents := range []string{`{`, `{}`, `{"en":{"name":"English","region":"en-GB"}}`, `{"hu":{"name":"","region":"hu-HU"}}`, `{"hu":{"name":"Magyar","region":""}}`, `{"hu":{"name":"Magyar","region":"hu-HU"},"../de":{"name":"Deutsch","region":"de-DE"}}`} {
		t.Run(contents, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid registry accepted")
				}
			}()
			loadLanguages([]byte(contents))
		})
	}
}

func TestCurrentReadsTheEnvironmentAndFallsBackToHungarian(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  Language
	}{{"", Hungarian}, {"hu", Hungarian}, {"en", English}, {"de", Hungarian}, {"EN", Hungarian}, {"en; injected", Hungarian}} {
		t.Run(tc.input, func(t *testing.T) {
			t.Setenv("PRINTERMS_LANGUAGE", tc.input)
			if got := Current(); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseAcceptsOnlyExactLanguageCodes(t *testing.T) {
	for _, tc := range []struct {
		input   string
		want    Language
		invalid bool
	}{
		{"", Hungarian, false}, {"hu", Hungarian, false}, {"en", English, false},
		{"de", Hungarian, true}, {"EN", Hungarian, true}, {" en", Hungarian, true}, {"en; injected", Hungarian, true},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := Parse(tc.input)
			if got != tc.want || (err != nil) != tc.invalid {
				t.Fatalf("Parse(%q) = %q, %v", tc.input, got, err)
			}
		})
	}
}
