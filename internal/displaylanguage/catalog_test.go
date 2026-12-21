package displaylanguage

import (
	"testing"
	"testing/fstest"
)

type testMessages struct{ Title string }

func TestLoadCatalogIncludesAdditionalLanguage(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{
		"test.hu.json": {Data: []byte(`{"Title":"Magyar %s"}`)},
		"test.en.json": {Data: []byte(`{"Title":"English %s"}`)},
		"test.de.json": {Data: []byte(`{"Title":"Deutsch %s"}`)},
	}
	catalog, err := loadCatalog[testMessages](files, "test", []Language{Hungarian, English, "de"})
	if err != nil || len(catalog) != 3 || catalog["de"].Title != "Deutsch %s" {
		t.Fatalf("catalog=%v error=%v", catalog, err)
	}
}

func TestLoadCatalogRejectsIncompleteOrInvalidMessages(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"malformed": "{", "trailing": `{"Title":"English %s"} {}`,
		"missing": `{}`, "blank": `{"Title":" "}`,
		"wrong type": `{"Title":1}`, "unknown field": `{"Title":"English %s","Other":"Extra"}`,
		"format mismatch": `{"Title":"English %d"}`,
	} {
		t.Run(name, func(t *testing.T) {
			files := fstest.MapFS{
				"test.hu.json": {Data: []byte(`{"Title":"Magyar %s"}`)},
				"test.en.json": {Data: []byte(content)},
			}
			if _, err := loadCatalog[testMessages](files, "test", []Language{Hungarian, English}); err == nil {
				t.Fatal("invalid messages accepted")
			}
		})
	}
	if _, err := loadCatalog[testMessages](fstest.MapFS{}, "test", Supported()); err == nil {
		t.Fatal("missing language accepted")
	}
	if err := validateCatalog(map[Language]testMessages{English: {Title: "English"}}); err == nil {
		t.Fatal("missing Hungarian source accepted")
	}
	if err := validateCatalog(map[Language]int{Hungarian: 1}); err == nil {
		t.Fatal("unsupported message type accepted")
	}
}

func TestMustLoadCatalogStopsOnBrokenEmbeddedMessages(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("broken embedded catalogue did not stop loading")
		}
	}()
	MustLoadCatalog[testMessages](fstest.MapFS{}, "test")
}

func TestMessageParametersSupportNamedOrderAndQuotedItems(t *testing.T) {
	for _, test := range []struct {
		source, target, field string
		matching              bool
	}{
		{"{min} {max} {item}", "{quotedItem} {max} {min}", "PrefixOutOfBounds", true},
		{"{item}", "{item} {max}", "Invalid", false},
		{"{item}", "{item} {item}", "Invalid", false},
		{"sudo agent", "sudo env LANGUAGE={language} agent", "NativeCommand", true},
		{"Banner", "Banner {language}", "CodeBanner", false},
		{"%s %d", "%d %s", "Title", false},
	} {
		if got := matchingMessageParameters(test.source, test.target, test.field); got != test.matching {
			t.Errorf("source=%q target=%q field=%s matching=%v", test.source, test.target, test.field, got)
		}
	}
}
