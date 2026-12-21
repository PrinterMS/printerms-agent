package windowsinstaller

import (
	"errors"
	"flag"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/windowslayout"
)

func TestParseSetupArgsRanges(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{name: "no ranges", args: nil, want: nil},
		{name: "equals form", args: []string{"--ranges=10.20.0.5/24,10.20.1.15"}, want: []string{"10.20.0.0/24", "10.20.1.15"}},
		{name: "separate value", args: []string{"--ranges", "10.20.0.0/24"}, want: []string{"10.20.0.0/24"}},
		{name: "single dash with quiet", args: []string{"-quiet", "-ranges=10.20.1.15"}, want: []string{"10.20.1.15"}},
		{name: "spaces and empty items", args: []string{"--ranges= 10.20.0.0/24 , ,10.20.0.0/24"}, want: []string{"10.20.0.0/24"}},
		{name: "empty value", args: []string{"--ranges="}, want: nil},
		{name: "deprecated invitation flag still parses", args: []string{"--invitation-file", "x.txt", "--ranges=10.1.0.0/16"}, want: []string{"10.1.0.0/16"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parsed, err := ParseSetupArgs(test.args, io.Discard)
			if err != nil {
				t.Fatalf("ParseSetupArgs(%q): %v", test.args, err)
			}
			if !slices.Equal(parsed.RequestedCIDRs, test.want) {
				t.Fatalf("RequestedCIDRs = %q, want %q", parsed.RequestedCIDRs, test.want)
			}
		})
	}
}

func TestParseSetupArgsFlags(t *testing.T) {
	parsed, err := ParseSetupArgs([]string{"--quiet", "--uninstall"}, io.Discard)
	if err != nil || !parsed.Quiet || !parsed.Uninstall || parsed.ShowVersion {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	parsed, err = ParseSetupArgs([]string{"--version"}, io.Discard)
	if err != nil || !parsed.ShowVersion {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	if _, err := ParseSetupArgs([]string{"--help"}, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("--help error = %v, want flag.ErrHelp", err)
	}
	if _, err := ParseSetupArgs([]string{"--nope"}, io.Discard); err == nil {
		t.Fatal("an unknown flag was accepted")
	}
}

func TestParseSetupArgsRejectsInvalidRangesInHungarian(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "hu")
	for _, value := range []string{"10.0.0.0/8", "fd00::/64", "127.0.0.1", "0.1.2.3", "printer.local", "10.0.0.1,nope"} {
		_, err := ParseSetupArgs([]string{"--quiet", "--ranges=" + value}, io.Discard)
		if err == nil {
			t.Fatalf("--ranges=%s was accepted", value)
		}
		if !strings.HasPrefix(err.Error(), "érvénytelen --ranges érték: ") || !strings.Contains(err.Error(), "Példa:") {
			t.Fatalf("--ranges=%s error = %q, want the Hungarian installer message", value, err)
		}
	}
	if _, err := ParseSetupArgs([]string{"--ranges"}, io.Discard); err == nil {
		t.Fatal("--ranges without a value was accepted")
	}
}

func TestSetupLanguageDoesNotChangeRangeValidation(t *testing.T) {
	for _, language := range []string{"hu", "en"} {
		t.Run(language, func(t *testing.T) {
			t.Setenv("PRINTERMS_LANGUAGE", language)
			parsed, err := ParseSetupArgs([]string{"--quiet", "--ranges=10.20.0.5/24,10.20.1.15,10.20.0.0/24"}, io.Discard)
			if err != nil || !parsed.Quiet || !slices.Equal(parsed.RequestedCIDRs, []string{"10.20.0.0/24", "10.20.1.15"}) {
				t.Fatalf("parsed=%+v err=%v", parsed, err)
			}
			for _, value := range []string{"10.0.0.0/8", "fd00::/64", "127.0.0.1", "0.1.2.3", "printer.local", "10.0.0.1,nope"} {
				_, err := ParseSetupArgs([]string{"--ranges=" + value}, io.Discard)
				if err == nil {
					t.Fatalf("accepted %q", value)
				}
				if language == "en" && (!strings.HasPrefix(err.Error(), "invalid --ranges value:") || !strings.Contains(err.Error(), "Example:") || strings.ContainsAny(err.Error(), "áéíóöőúüű")) {
					t.Fatalf("non-English range error: %v", err)
				}
			}
		})
	}
}

func TestSetupRejectsUnsupportedDisplayLanguageBeforeParsingFlags(t *testing.T) {
	for _, language := range []string{"de", "EN", " en", "en; injected"} {
		t.Run(language, func(t *testing.T) {
			t.Setenv("PRINTERMS_LANGUAGE", language)
			_, err := ParseSetupArgs([]string{"--nope"}, io.Discard)
			if err == nil || err.Error() != "unsupported display language; use hu or en" {
				t.Fatalf("language validation did not precede flag parsing: %v", err)
			}
		})
	}
}

func TestParseSetupArgsRefusesLinkLocalAndMetadataRanges(t *testing.T) {
	cases := []struct {
		value string
		kind  config.ScanRangeErrorKind
	}{
		{"169.254.1.0/24", config.ScanRangeLinkLocal},
		{"169.254.1.5", config.ScanRangeLinkLocal},
		{"169.254.169.254", config.ScanRangeMetadata},
		{"169.254.0.0/16", config.ScanRangeMetadata},
		{"100.100.100.200", config.ScanRangeMetadata},
		{"10.20.0.0/24,169.254.1.0/24", config.ScanRangeLinkLocal},
	}
	for _, test := range cases {
		t.Run("hu "+test.value, func(t *testing.T) {
			t.Setenv("PRINTERMS_LANGUAGE", "hu")
			_, err := ParseSetupArgs([]string{"--quiet", "--ranges=" + test.value}, io.Discard)
			var cause *config.ScanRangeError
			if err == nil || !errors.As(err, &cause) || cause.Kind != test.kind {
				t.Fatalf("--ranges=%s error = %v, want range error kind %d", test.value, err, test.kind)
			}
			want := "érvénytelen --ranges érték: " + cause.Hungarian() + ". Példa: --ranges=10.20.0.0/24,10.20.1.15"
			if err.Error() != want {
				t.Fatalf("--ranges=%s error = %q, want %q", test.value, err.Error(), want)
			}
			if strings.Contains(err.Error(), "érvénytelen IPv4-cím vagy tartomány") {
				t.Fatalf("--ranges=%s fell back to the generic invalid-range wording: %q", test.value, err)
			}
			if !strings.Contains(err.Error(), cause.Item) {
				t.Fatalf("--ranges=%s error does not name the offending range: %q", test.value, err)
			}
		})
		t.Run("en "+test.value, func(t *testing.T) {
			t.Setenv("PRINTERMS_LANGUAGE", "en")
			_, err := ParseSetupArgs([]string{"--ranges=" + test.value}, io.Discard)
			var cause *config.ScanRangeError
			if err == nil || !errors.As(err, &cause) || cause.Kind != test.kind {
				t.Fatalf("--ranges=%s error = %v, want range error kind %d", test.value, err, test.kind)
			}
			want := "invalid --ranges value: " + cause.Error() + ". Example: --ranges=10.20.0.0/24,10.20.1.15"
			if err.Error() != want {
				t.Fatalf("--ranges=%s error = %q, want %q", test.value, err.Error(), want)
			}
		})
	}
}

func TestParseSetupArgsKeepsPublicRangesOnThisComputer(t *testing.T) {
	parsed, err := ParseSetupArgs([]string{"--quiet", "--ranges=203.0.113.9/24,8.8.8.8"}, io.Discard)
	if err != nil || !slices.Equal(parsed.RequestedCIDRs, []string{"203.0.113.0/24", "8.8.8.8"}) {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	if requestable := config.RequestableScanRanges(parsed.RequestedCIDRs); len(requestable) != 0 {
		t.Fatalf("public Setup ranges would be requested from the cloud: %q", requestable)
	}
}

func TestParseSetupArgsUpdateMode(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "not given", args: nil, want: ""},
		{name: "equals form approval", args: []string{"--update-mode=approval"}, want: "approval"},
		{name: "separate value automatic", args: []string{"--update-mode", "automatic"}, want: "automatic"},
		{name: "single dash with quiet and ranges", args: []string{"-quiet", "-ranges=10.20.1.15", "-update-mode=Automatic"}, want: "automatic"},
		{name: "empty value means not given", args: []string{"--update-mode="}, want: ""},
		{name: "managed for IT", args: []string{"--quiet", "--update-mode=managed"}, want: "managed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parsed, err := ParseSetupArgs(test.args, io.Discard)
			if err != nil {
				t.Fatalf("ParseSetupArgs(%q): %v", test.args, err)
			}
			if parsed.UpdateMode != test.want {
				t.Fatalf("UpdateMode = %q, want %q", parsed.UpdateMode, test.want)
			}
		})
	}
}

func TestParseSetupArgsRejectsInvalidUpdateModeBeforeAnythingChanges(t *testing.T) {
	for _, language := range []string{"hu", "en"} {
		t.Run(language, func(t *testing.T) {
			t.Setenv("PRINTERMS_LANGUAGE", language)
			for _, value := range []string{"manage", "auto", "on", "approval,automatic"} {
				parsed, err := ParseSetupArgs([]string{"--quiet", "--ranges=10.20.0.0/24", "--update-mode=" + value}, io.Discard)
				if err == nil {
					t.Fatalf("--update-mode=%s was accepted: %+v", value, parsed)
				}
				want := map[string]string{"hu": "érvénytelen --update-mode érték: ", "en": "invalid --update-mode value: "}[language]
				if !strings.HasPrefix(err.Error(), want) || !strings.Contains(err.Error(), strconv.Quote(value)) {
					t.Fatalf("--update-mode=%s error = %q", value, err)
				}
			}
			if _, err := ParseSetupArgs([]string{"--update-mode"}, io.Discard); err == nil {
				t.Fatal("--update-mode without a value was accepted")
			}
		})
	}
}

func TestParseSetupArgsAcceptsTheTrayRestartArgument(t *testing.T) {
	parsed, err := ParseSetupArgs([]string{windowslayout.RestartServiceArgument, "--quiet"}, io.Discard)
	if err != nil || !parsed.RestartService || !parsed.Quiet || parsed.Uninstall {
		t.Fatalf("ParseSetupArgs(--restart-service --quiet) = %+v, %v", parsed, err)
	}
}

func TestParseSetupArgsTrayChoice(t *testing.T) {
	for arguments, want := range map[string]string{"": "", "--no-tray": TrayChoiceDisabled, "--tray": TrayChoiceEnabled} {
		var parsed SetupArgs
		var err error
		if arguments == "" {
			parsed, err = ParseSetupArgs(nil, io.Discard)
		} else {
			parsed, err = ParseSetupArgs([]string{arguments, "--quiet"}, io.Discard)
		}
		if err != nil || parsed.TrayChoice != want {
			t.Fatalf("ParseSetupArgs(%q) tray choice = %q, %v; want %q", arguments, parsed.TrayChoice, err, want)
		}
	}
	if _, err := ParseSetupArgs([]string{"--no-tray", "--tray"}, io.Discard); err == nil {
		t.Fatal("--no-tray together with --tray was accepted")
	}
}

func TestInstallTrayChoiceIsRemembered(t *testing.T) {
	cases := []struct{ existing, choice, want string }{
		{"", "", ""},
		{"", TrayChoiceDisabled, config.WindowsTrayDisabled},
		{config.WindowsTrayDisabled, "", config.WindowsTrayDisabled},
		{config.WindowsTrayDisabled, TrayChoiceEnabled, ""},
	}
	for _, tc := range cases {
		if got := installTrayChoice(tc.existing, tc.choice); got != tc.want {
			t.Errorf("installTrayChoice(%q, %q) = %q, want %q", tc.existing, tc.choice, got, tc.want)
		}
	}
}
