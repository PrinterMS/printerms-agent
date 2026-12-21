package deviceauth

import (
	"bytes"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestActivationCodeCommandMatchesThePlatform(t *testing.T) {
	for _, testCase := range []struct{ goos, runtimeMode, want string }{
		{"linux", "native", "sudo printerms-agent --activation-code"},
		{"darwin", "native", "sudo printerms-agent --activation-code"},
		{"linux", "container", "docker exec <konténer neve> printerms-agent --activation-code"},
		{"windows", "native", `"%ProgramFiles%\PrinterMS\Agent\printerms-agent.exe" --activation-code (rendszergazdaként)`},
	} {
		if got := activationCodeCommand(testCase.goos, testCase.runtimeMode); got != testCase.want {
			t.Fatalf("activationCodeCommand(%s, %s)=%q want %q", testCase.goos, testCase.runtimeMode, got, testCase.want)
		}
	}
}

func TestCodeBannerShowsExpiryInTheMachineTimeZone(t *testing.T) {
	budapest, err := time.LoadLocation("Europe/Budapest")
	if err != nil {
		t.Skip("no tzdata")
	}
	previous := time.Local
	time.Local = budapest
	t.Cleanup(func() { time.Local = previous })

	var output bytes.Buffer
	if err := WriteCodeBanner(&output, "JEPT-2LIL", time.Date(2026, time.September, 24, 22, 21, 0, 0, time.UTC), "cmd"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Érvényes eddig: 2026-09-25 00:21.") || strings.Contains(output.String(), "UTC") {
		t.Fatalf("expiry not shown in local time without a zone label:\n%s", output.String())
	}
}

func TestBannersShowTheCodeAndTheCommand(t *testing.T) {
	var output bytes.Buffer
	expires := time.Date(2026, time.September, 24, 22, 21, 0, 0, time.UTC)
	if err := WriteCodeBanner(&output, "JEPT-2LIL", expires, "sudo printerms-agent --activation-code"); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"AKTIVÁLÁSI KÓD: JEPT-2LIL", "Hálózatok > Új ügynök", "sudo printerms-agent --activation-code", "Érvényes eddig: "} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("code banner lacks %q:\n%s", expected, output.String())
		}
	}
	for _, write := range []func(*bytes.Buffer) error{
		func(b *bytes.Buffer) error { return WriteDeniedBanner(b, "RESUME-CMD") },
		func(b *bytes.Buffer) error { return WriteDormantBanner(b, "RESUME-CMD") },
	} {
		output.Reset()
		if err := write(&output); err != nil || !strings.Contains(output.String(), "RESUME-CMD") {
			t.Fatalf("banner lacks the resume command: %q err=%v", output.String(), err)
		}
	}
	output.Reset()
	if err := WriteSetupCodeBanner(&output, "JEPT-2LIL", expires); err != nil ||
		!strings.Contains(output.String(), "AKTIVÁLÁSI KÓD: JEPT-2LIL") ||
		!strings.Contains(output.String(), "futtassa újra ugyanazt a telepítést") ||
		strings.Contains(output.String(), "--activation-code") {
		t.Fatalf("setup banner=%q err=%v", output.String(), err)
	}
	output.Reset()
	if err := WriteApprovedBanner(&output, Approval{NetworkName: "Iroda"}); err != nil ||
		!strings.Contains(output.String(), "Szervezet:    -") || !strings.Contains(output.String(), "Hálózat:      Iroda") {
		t.Fatalf("approved banner=%q err=%v", output.String(), err)
	}
}

func TestActivationCatalogIsCompleteWithMatchingParameters(t *testing.T) {
	hu := reflect.ValueOf(activationCatalog[displaylanguage.Hungarian])
	en := reflect.ValueOf(activationCatalog[displaylanguage.English])
	for index := 0; index < hu.NumField(); index++ {
		original, translated := hu.Field(index).String(), en.Field(index).String()
		if original == "" || translated == "" || strings.Count(original, "%s") != strings.Count(translated, "%s") {
			t.Fatalf("incomplete or mismatched %s", hu.Type().Field(index).Name)
		}
	}
}
func TestEnglishActivationBannersPreserveCodeCommandNamesAndLocalExpiry(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "en")
	expires := time.Date(2026, 10, 9, 12, 30, 0, 0, time.FixedZone("office", 7200))
	var output bytes.Buffer
	if err := WriteCodeBanner(&output, "ABCD-EFGH", expires, "RESUME-COMMAND"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ACTIVATION CODE: ABCD-EFGH", "Networks > New agent", expires.Local().Format("2006-01-02 15:04"), "RESUME-COMMAND"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing %q: %s", want, output.String())
		}
	}
	output.Reset()
	if err := WriteSetupCodeBanner(&output, "ABCD-EFGH", expires); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "run the same installer again") || strings.Contains(output.String(), "--activation-code") {
		t.Fatal("setup must not refer to an agent that is not installed yet")
	}
	output.Reset()
	if err := WriteApprovedBanner(&output, Approval{OrganizationName: "Magyar Kft.", NetworkName: "Iroda & %s"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Organisation: Magyar Kft.", "Network:      Iroda & %s", "Agent name:   -"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("lost literal customer data %q", want)
		}
	}
	for _, write := range []func(*bytes.Buffer) error{func(b *bytes.Buffer) error { return WriteDeniedBanner(b, "RESUME-COMMAND") }, func(b *bytes.Buffer) error { return WriteDormantBanner(b, "RESUME-COMMAND") }} {
		output.Reset()
		if err := write(&output); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(output.String(), "RESUME-COMMAND") {
			t.Fatal("resume command missing")
		}
	}
	for _, tc := range []struct{ goos, mode, want string }{{"linux", "native", "sudo env PRINTERMS_LANGUAGE=en"}, {"darwin", "native", "sudo env PRINTERMS_LANGUAGE=en"}, {"linux", "container", "docker exec -e PRINTERMS_LANGUAGE=en <container-name>"}, {"windows", "native", `set "PRINTERMS_LANGUAGE=en"`}} {
		if got := activationCodeCommand(tc.goos, tc.mode); !strings.Contains(got, tc.want) || !strings.Contains(got, "--activation-code") {
			t.Fatalf("incorrect English resume command %q", got)
		}
	}
}
