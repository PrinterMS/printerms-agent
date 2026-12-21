package windowsinstaller

import (
	"errors"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

func TestRequestedRangeMessagesKeepExactHungarianAndEnglishWording(t *testing.T) {
	for _, language := range displaylanguage.Supported() {
		t.Run(string(language), func(t *testing.T) {
			for _, kind := range []config.ScanRangeErrorKind{config.ScanRangeInvalid, config.ScanRangePrefixOutOfBounds, config.ScanRangeReserved, config.ScanRangeLinkLocal, config.ScanRangeMetadata, config.ScanRangePublic, config.ScanRangeTooMany} {
				cause := &config.ScanRangeError{Kind: kind, Item: "literal %s {limit} \" $()"}
				got := localizeRequestedRangeError(cause, rangeCatalog[language])
				want := ""
				if language == displaylanguage.Hungarian {
					want = "érvénytelen --ranges érték: " + cause.Hungarian() + ". Példa: --ranges=10.20.0.0/24,10.20.1.15"
				}
				if language == displaylanguage.English {
					want = "invalid --ranges value: " + cause.Error() + ". Example: --ranges=10.20.0.0/24,10.20.1.15"
				}
				if want != "" && got.Error() != want {
					t.Fatalf("kind=%d got=%q want=%q", kind, got.Error(), want)
				}
				var original *config.ScanRangeError
				if !errors.As(got, &original) || original != cause {
					t.Fatal("typed original range cause lost")
				}
			}
		})
	}
}

func TestRequestedRangeMessagesAllowTranslatedOrderAndLiteralInput(t *testing.T) {
	messages := rangeCatalog[displaylanguage.English]
	messages.PrefixOutOfBounds = "Zwischen /{min} und /{max}: {item}"
	messages.Guidance = "Ungültiger Bereich: {detail}. Beispiel: --ranges=10.20.0.0/24"
	cause := &config.ScanRangeError{Kind: config.ScanRangePrefixOutOfBounds, Item: "raw {max} %s $(command)"}
	got := localizeRequestedRangeError(cause, messages)
	want := "Ungültiger Bereich: Zwischen /16 und /32: raw {max} %s $(command). Beispiel: --ranges=10.20.0.0/24"
	if got.Error() != want {
		t.Fatalf("got=%q want=%q", got.Error(), want)
	}
	for _, language := range displaylanguage.Supported() {
		cause := errors.New("literal {detail} %s")
		got := localizeRequestedRangeError(cause, rangeCatalog[language])
		if !errors.Is(got, cause) || !strings.Contains(got.Error(), cause.Error()) {
			t.Fatalf("unknown cause or literal detail lost: %v", got)
		}
	}
}
