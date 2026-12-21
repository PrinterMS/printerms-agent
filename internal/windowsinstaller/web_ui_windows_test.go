//go:build windows

package windowsinstaller

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

func TestSetupLanguageBridgePreservesOperationOptions(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "hu")
	options := UIOptions{Uninstall: true, RequestedCIDRs: []string{"10.20.0.0/24"}, Payload: []byte("unchanged-payload"), Release: ReleaseInfo{Version: "v2.0.0", Channel: "staging"}}
	controller := newInstallerUI(options)
	if controller.InitialState().Language != displaylanguage.Hungarian {
		t.Fatal("default language is not HU")
	}
	state, err := controller.SetLanguage("en")
	if err != nil || state.Language != displaylanguage.English || !state.Uninstall || state.LanguageLocked {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	if os.Getenv("PRINTERMS_LANGUAGE") != "en" || state.Progress.Title != "Ready" || strings.ContainsAny(state.Progress.Detail, "áéíóöőúüű") {
		t.Fatalf("incomplete English bridge state: %+v", state)
	}
	if controller.options.Release != options.Release || !slices.Equal(controller.options.Payload, options.Payload) || !slices.Equal(controller.options.RequestedCIDRs, options.RequestedCIDRs) {
		t.Fatal("language change modified operation options")
	}
	controller.operationStarted = true
	if _, err := controller.SetLanguage("hu"); err == nil || os.Getenv("PRINTERMS_LANGUAGE") != "en" {
		t.Fatal("language changed after transaction started")
	}
}

func TestSetupLanguageBridgeRejectsUnsupportedLanguages(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "hu")
	controller := newInstallerUI(UIOptions{Uninstall: true})
	for _, language := range []string{"", "de", "EN", "en'; injected"} {
		if _, err := controller.SetLanguage(language); err == nil {
			t.Fatalf("accepted %q", language)
		}
		if os.Getenv("PRINTERMS_LANGUAGE") != "hu" || controller.InitialState().Language != displaylanguage.Hungarian {
			t.Fatal("invalid language changed local presentation")
		}
	}
}

func TestSetupEnglishInitialAndFallbackText(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "en")
	controller := newInstallerUI(UIOptions{Uninstall: true})
	controller.options.Uninstall = false
	controller.options.PayloadError = errors.New("private-payload-details")
	state, err := controller.SetLanguage("en")
	if err != nil || !strings.Contains(state.PayloadError, "PMS-I000") || strings.Contains(state.PayloadError, "private-payload-details") {
		t.Fatalf("unsafe payload state=%+v err=%v", state, err)
	}
	if windowTitle(false) != "Install PrinterMS Agent" || windowTitle(true) != "Remove PrinterMS Agent" || actionText(true) != "Uninstall" || languageButtonLabel() != "Magyar" {
		t.Fatal("native fallback labels are not English")
	}
	if !strings.Contains(initialWebDetail(UIOptions{}, true), "settings will be preserved") {
		t.Fatal("English upgrade guidance is missing")
	}
}

func TestSetupWindowPassesTheCommandLineUpdateMode(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "en")
	controller := newInstallerUI(UIOptions{Uninstall: true, UpdateMode: "managed"})
	if got := installOptionsFor(controller.options); got.UpdateMode != "managed" {
		t.Fatalf("install options = %+v", got)
	}
}
