//go:build windows

package windowsinstaller

import (
	"slices"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

func TestInstallationConfigAppliesRequestedRanges(t *testing.T) {
	t.Parallel()
	paths := Paths{DataDir: `C:\ProgramData\PrinterMS\Agent`}
	release := ReleaseInfo{Channel: ReleaseChannelProduction, ServerURL: "https://api.printerms.com"}
	existing := config.Config{ServerURL: "https://api.printerms.com", DataDir: paths.DataDir, CIDRs: []string{"192.168.1.0/24"}}
	requested := []string{"10.20.0.0/24", "10.20.1.15"}

	fresh := installationConfig(paths, release, config.Config{}, false, InstallOptions{RequestedCIDRs: requested})
	if !slices.Equal(fresh.CIDRs, requested) || fresh.DataDir != paths.DataDir {
		t.Fatalf("new installation cidrs = %q, data dir %q", fresh.CIDRs, fresh.DataDir)
	}
	if plain := installationConfig(paths, release, config.Config{}, false, InstallOptions{}); len(plain.CIDRs) != 0 {
		t.Fatalf("new installation without --ranges wrote cidrs %q", plain.CIDRs)
	}

	kept := installationConfig(paths, release, existing, true, InstallOptions{})
	if !slices.Equal(kept.CIDRs, []string{"192.168.1.0/24"}) {
		t.Fatalf("update without --ranges changed cidrs to %q", kept.CIDRs)
	}
	replaced := installationConfig(paths, release, existing, true, InstallOptions{RequestedCIDRs: requested})
	if !slices.Equal(replaced.CIDRs, requested) {
		t.Fatalf("update with --ranges cidrs = %q", replaced.CIDRs)
	}
	requested[0] = "mutated"
	if replaced.CIDRs[0] != "10.20.0.0/24" {
		t.Fatal("installation config aliases the caller's --ranges slice")
	}
}

func TestInstallationConfigUpdateModeFreshAutomaticUpgradeKept(t *testing.T) {
	t.Parallel()
	paths := Paths{DataDir: `C:\ProgramData\PrinterMS\Agent`}
	release := ReleaseInfo{Channel: ReleaseChannelProduction, ServerURL: "https://api.printerms.com"}
	fresh := installationConfig(paths, release, config.Config{}, false, InstallOptions{})
	if fresh.Updates.Mode != config.UpdateModeAutomatic {
		t.Fatalf("new installation updates.mode = %q, want automatic", fresh.Updates.Mode)
	}
	existing := config.Config{
		ServerURL: "https://api.printerms.com", DataDir: paths.DataDir,
		Updates: config.UpdateConfig{Mode: upgradedUpdateMode(config.UpdateModeApproval)},
	}
	if upgraded := installationConfig(paths, release, existing, true, InstallOptions{}); upgraded.Updates.Mode != config.UpdateModeApproval {
		t.Fatalf("upgrade updates.mode = %q, want the existing approval", upgraded.Updates.Mode)
	}
}

func TestInstallationConfigWritesTheChosenUpdateMode(t *testing.T) {
	t.Parallel()
	paths := Paths{DataDir: `C:\ProgramData\PrinterMS\Agent`}
	release := ReleaseInfo{Channel: ReleaseChannelProduction, ServerURL: "https://api.printerms.com"}
	if fresh := installationConfig(paths, release, config.Config{}, false, InstallOptions{UpdateMode: config.UpdateModeAutomatic}); fresh.Updates.Mode != config.UpdateModeAutomatic {
		t.Fatalf("new installation with --update-mode=automatic wrote %q", fresh.Updates.Mode)
	}
	if fresh := installationConfig(paths, release, config.Config{}, false, InstallOptions{UpdateMode: config.UpdateModeApproval}); fresh.Updates.Mode != config.UpdateModeApproval {
		t.Fatalf("new installation with --update-mode=approval wrote %q", fresh.Updates.Mode)
	}
	automatic := config.Config{ServerURL: "https://api.printerms.com", DataDir: paths.DataDir, Updates: config.UpdateConfig{Mode: config.UpdateModeAutomatic}}
	if upgraded := installationConfig(paths, release, automatic, true, InstallOptions{UpdateMode: config.UpdateModeApproval}); upgraded.Updates.Mode != config.UpdateModeApproval {
		t.Fatalf("upgrade with --update-mode=approval kept %q", upgraded.Updates.Mode)
	}
	managed := config.Config{ServerURL: "https://api.printerms.com", DataDir: paths.DataDir, Updates: config.UpdateConfig{Mode: config.UpdateModeManaged}}
	if upgraded := installationConfig(paths, release, managed, true, InstallOptions{}); upgraded.Updates.Mode != config.UpdateModeManaged {
		t.Fatalf("upgrade without --update-mode changed managed to %q", upgraded.Updates.Mode)
	}
	if upgraded := installationConfig(paths, release, managed, true, InstallOptions{UpdateMode: config.UpdateModeAutomatic}); upgraded.Updates.Mode != config.UpdateModeAutomatic {
		t.Fatalf("upgrade with --update-mode=automatic kept %q", upgraded.Updates.Mode)
	}
}
