package windowsinstaller

import (
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestParseSetupUpdateModeAcceptsTheThreeAgentModes(t *testing.T) {
	for value, want := range map[string]string{
		"":             "",
		"   ":          "",
		"approval":     config.UpdateModeApproval,
		" Approval ":   config.UpdateModeApproval,
		"AUTOMATIC":    config.UpdateModeAutomatic,
		"automatic\n":  config.UpdateModeAutomatic,
		"\tautomatic ": config.UpdateModeAutomatic,
		"managed":      config.UpdateModeManaged,
		" Managed":     config.UpdateModeManaged,
	} {
		got, err := ParseSetupUpdateMode(value)
		if err != nil || got != want {
			t.Errorf("ParseSetupUpdateMode(%q) = %q, %v; want %q", value, got, err, want)
		}
	}
}

func TestParseSetupUpdateModeRefusesEveryOtherValueInTheSelectedLanguage(t *testing.T) {
	invalid := []string{"auto", "approve", "manual", "automatic,approval", "approval --ranges=10.0.0.0/24", "jóváhagyás"}
	for _, language := range []string{"hu", "en"} {
		t.Run(language, func(t *testing.T) {
			t.Setenv("PRINTERMS_LANGUAGE", language)
			for _, value := range invalid {
				got, err := ParseSetupUpdateMode(value)
				if err == nil || got != "" {
					t.Fatalf("ParseSetupUpdateMode(%q) = %q, %v; want an error", value, got, err)
				}
				prefix := map[string]string{"hu": "érvénytelen --update-mode érték: ", "en": "invalid --update-mode value: "}[language]
				if !strings.HasPrefix(err.Error(), prefix) || !strings.Contains(err.Error(), "--update-mode=approval") || !strings.Contains(err.Error(), "--update-mode=automatic") || !strings.Contains(err.Error(), "--update-mode=managed") {
					t.Fatalf("ParseSetupUpdateMode(%q) error = %q, want the %s Setup message", value, err, language)
				}
				if language == "en" && strings.ContainsAny(err.Error(), "áéíóöőúüű") && !strings.Contains(value, "á") {
					t.Fatalf("non-English update mode error: %q", err)
				}
			}
		})
	}
}

func TestInstallUpdateModeNewInstallationAndUpgrade(t *testing.T) {
	cases := []struct {
		name      string
		existing  string
		upgrade   bool
		requested string
		want      string
	}{
		{"new installation without a choice follows PrinterMS", "", false, "", config.UpdateModeAutomatic},
		{"new installation ignores a leftover existing mode", config.UpdateModeApproval, false, "", config.UpdateModeAutomatic},
		{"new installation with automatic", "", false, config.UpdateModeAutomatic, config.UpdateModeAutomatic},
		{"new installation with approval", "", false, config.UpdateModeApproval, config.UpdateModeApproval},
		{"new installation with managed", "", false, config.UpdateModeManaged, config.UpdateModeManaged},
		{"upgrade keeps automatic", config.UpdateModeAutomatic, true, "", config.UpdateModeAutomatic},
		{"upgrade keeps managed", config.UpdateModeManaged, true, "", config.UpdateModeManaged},
		{"upgrade keeps approval", config.UpdateModeApproval, true, "", config.UpdateModeApproval},
		{"upgrade without a mode gets approval", "", true, "", config.UpdateModeApproval},
		{"upgrade with an invalid mode gets approval", "force", true, "", config.UpdateModeApproval},
		{"upgrade with --update-mode=approval replaces automatic", config.UpdateModeAutomatic, true, config.UpdateModeApproval, config.UpdateModeApproval},
		{"upgrade with --update-mode=automatic replaces managed", config.UpdateModeManaged, true, config.UpdateModeAutomatic, config.UpdateModeAutomatic},
		{"upgrade with --update-mode=managed replaces automatic", config.UpdateModeAutomatic, true, config.UpdateModeManaged, config.UpdateModeManaged},
		{"an unparsed choice gets the default on a new installation", "", false, "force", config.UpdateModeAutomatic},
		{"an unparsed choice never replaces an upgrade's mode", config.UpdateModeManaged, true, "anything", config.UpdateModeManaged},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := installUpdateMode(test.existing, test.upgrade, test.requested); got != test.want {
				t.Fatalf("installUpdateMode(%q, %v, %q) = %q, want %q", test.existing, test.upgrade, test.requested, got, test.want)
			}
		})
	}
}

func TestUpgradedUpdateModePreservesTheExistingMode(t *testing.T) {
	t.Parallel()
	for existing, want := range map[string]string{
		"automatic":   config.UpdateModeAutomatic,
		"managed":     config.UpdateModeManaged,
		"approval":    config.UpdateModeApproval,
		" Automatic ": config.UpdateModeAutomatic,
		"":            config.UpdateModeApproval,
		"   ":         config.UpdateModeApproval,
		"force":       config.UpdateModeApproval,
		"automatic\n": config.UpdateModeAutomatic,
	} {
		if got := upgradedUpdateMode(existing); got != want {
			t.Errorf("upgradedUpdateMode(%q) = %q, want %q", existing, got, want)
		}
	}
}

func TestEverySetupUpdateModeIsAValidAgentMode(t *testing.T) {
	for _, mode := range []string{config.UpdateModeApproval, config.UpdateModeAutomatic, config.UpdateModeManaged} {
		if !isSetupUpdateMode(mode) {
			t.Fatalf("%q is not a Setup mode", mode)
		}
		cfg := config.Config{Updates: config.UpdateConfig{Mode: mode}, RuntimeMode: "native"}
		if cfg.UpdateMode() != mode || cfg.AllowsManagedUpdates() == (mode == config.UpdateModeManaged) {
			t.Fatalf("agent reads Setup mode %q as %q", mode, cfg.UpdateMode())
		}
	}
	if isSetupUpdateMode("") {
		t.Fatal("an empty value is a Setup mode")
	}
	defaults := config.Config{Updates: config.UpdateConfig{Mode: newInstallationUpdateMode("")}, RuntimeMode: "native"}
	if !defaults.AllowsManagedUpdates() || defaults.RequiresApproval() {
		t.Fatal("the default new installation mode blocks cloud-assigned updates")
	}
}
