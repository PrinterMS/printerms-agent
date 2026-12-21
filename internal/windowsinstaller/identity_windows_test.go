//go:build windows

package windowsinstaller

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestReadFixedDeviceTokenUsesBackupPrivilegeForSystemOnlyLegacyState(t *testing.T) {
	requireElevatedBoundaryTest(t)

	dataDir := t.TempDir()
	tokenPath := filepath.Join(dataDir, "device_token")
	token := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 31))
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = withRestorePrivilege(func() error {
			return applySDDL(tokenPath, windows.SE_FILE_OBJECT, systemAdministratorsFileSDDL)
		})
	})
	if err := withRestorePrivilege(func() error {
		return applySDDL(tokenPath, windows.SE_FILE_OBJECT, "O:SYD:P(A;;FA;;;SY)")
	}); err != nil {
		t.Fatalf("protect legacy token as SYSTEM-only: %v", err)
	}

	got, err := readFixedDeviceToken(dataDir)
	if err != nil {
		t.Fatalf("read SYSTEM-only legacy token through backup privilege: %v", err)
	}
	if got != token {
		t.Fatalf("readFixedDeviceToken() = %q, want %q", got, token)
	}
}

func TestValidateQuarantineSourceRejectsUnsafeMarkerBeforeCommit(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name    string
		marker  []byte
		wantErr bool
	}{
		{name: "nonempty bounded corrupt marker remains preservable", marker: []byte("truncated-old-token")},
		{name: "empty marker", marker: nil, wantErr: true},
		{name: "oversized marker", marker: bytes.Repeat([]byte{'x'}, maximumDeviceTokenBytes+1), wantErr: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			dataDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dataDir, "device_token"), testCase.marker, 0o600); err != nil {
				t.Fatal(err)
			}
			tx := transaction{
				paths:              Paths{DataDir: dataDir},
				hadDataDir:         true,
				quarantineOldState: true,
			}
			err := tx.validateQuarantineSource()
			if testCase.wantErr && err == nil {
				t.Fatal("unsafe orphan marker was accepted before filesystem mutation")
			}
			if !testCase.wantErr && err != nil {
				t.Fatalf("bounded orphan marker was rejected: %v", err)
			}
		})
	}
}

func TestInstalledIdentitySourcesInfersExactLegacyProductionOrigin(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	dataDir := filepath.Join(root, "state")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	token := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 13))
	if err := os.WriteFile(filepath.Join(dataDir, "device_token"), []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	configuration, err := json.Marshal(map[string]string{
		"server_url": "https://api.printerms.com",
		"data_dir":   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(installDir, AgentConfigName)
	if err := os.WriteFile(configPath, configuration, 0o600); err != nil {
		t.Fatal(err)
	}
	sources, err := installedIdentitySources(Paths{ConfigPath: configPath, DataDir: dataDir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 1 || sources[0].Channel != ReleaseChannelProduction || sources[0].ServerURL != "https://api.printerms.com" {
		t.Fatalf("installedIdentitySources() = %+v", sources)
	}
}

func TestInstalledIdentitySourcesFailsClosedForUnknownLegacyOrigin(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	dataDir := filepath.Join(root, "state")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	token := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 15))
	if err := os.WriteFile(filepath.Join(dataDir, "device_token"), []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	configuration, err := json.Marshal(map[string]string{
		"server_url": "https://wrong.example",
		"data_dir":   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(installDir, AgentConfigName)
	if err := os.WriteFile(configPath, configuration, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installedIdentitySources(Paths{ConfigPath: configPath, DataDir: dataDir}, nil); err == nil {
		t.Fatal("identity token with unknown legacy origin was accepted")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "device_token")); err != nil {
		t.Fatalf("token was removed while provenance validation failed: %v", err)
	}
}

func TestInstalledIdentityInventoryReportsOrphanedFixedTokenWithoutDeletingIt(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "state")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dataDir, "device_token")
	token := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 23))
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := Paths{
		ConfigPath: filepath.Join(root, "missing-install", AgentConfigName),
		DataDir:    dataDir,
	}

	sources, unresolved, err := installedIdentityInventory(paths, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 0 || len(unresolved) != 1 || !strings.EqualFold(unresolved[0], dataDir) {
		t.Fatalf("installedIdentityInventory() = sources %+v, unresolved %+v", sources, unresolved)
	}
	if _, err := installedIdentitySources(paths, nil); err == nil {
		t.Fatal("fail-closed identity lookup accepted a token without provenance")
	}
	if raw, err := os.ReadFile(tokenPath); err != nil || string(raw) != token {
		t.Fatalf("orphaned token changed during inventory: value %q, error %v", raw, err)
	}
}

func TestInstalledIdentityInventoryQuarantinesCorruptDirectTokenMarker(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "state")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dataDir, "device_token")
	if err := os.WriteFile(tokenPath, []byte("truncated-old-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := Paths{ConfigPath: filepath.Join(root, "missing-agent.json"), DataDir: dataDir}

	sources, unresolved, err := installedIdentityInventory(paths, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 0 || len(unresolved) != 1 || !strings.EqualFold(unresolved[0], dataDir) {
		t.Fatalf("installedIdentityInventory() = sources %+v, unresolved %+v", sources, unresolved)
	}
	if raw, err := os.ReadFile(tokenPath); err != nil || string(raw) != "truncated-old-token" {
		t.Fatalf("corrupt token marker changed during inventory: value %q, error %v", raw, err)
	}
}

func TestInstalledIdentitySourcesDoesNotSubstituteLegacyConfigForFixedIdentity(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	fixedInstallDir := filepath.Join(root, "fixed-install")
	legacyInstallDir := filepath.Join(root, "legacy-install")
	dataDir := filepath.Join(root, "fixed-state")
	for _, directory := range []string{fixedInstallDir, legacyInstallDir, dataDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	token := "dca_live_" + base64.RawURLEncoding.EncodeToString(bytesFilled(32, 19))
	if err := os.WriteFile(filepath.Join(dataDir, "device_token"), []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyConfiguration, err := json.Marshal(map[string]string{
		"server_url": "https://api.printerms.com",
		"data_dir":   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyInstallDir, AgentConfigName), legacyConfiguration, 0o600); err != nil {
		t.Fatal(err)
	}
	paths := Paths{
		ConfigPath:        filepath.Join(fixedInstallDir, AgentConfigName),
		DataDir:           dataDir,
		LegacyInstallDirs: []string{legacyInstallDir},
	}
	if _, err := installedIdentitySources(paths, nil); err == nil {
		t.Fatal("legacy configuration was accepted as provenance for the fixed identity")
	}
}

func TestFreshInstallationConfigPersistsReleaseProvenance(t *testing.T) {
	t.Parallel()

	configuration := freshInstallationConfig(Paths{DataDir: `C:\ProgramData\PrinterMS\Agent`}, ReleaseInfo{
		Channel:   ReleaseChannelStaging,
		ServerURL: "https://api-staging.printerms.com",
	})
	if configuration.ReleaseChannel != ReleaseChannelStaging || configuration.ServerURL != "https://api-staging.printerms.com" {
		t.Fatalf("fresh installation provenance = channel %q, server %q", configuration.ReleaseChannel, configuration.ServerURL)
	}
	if configuration.Updates.Mode != "automatic" || configuration.UpdateMode() != "automatic" {
		t.Fatalf("fresh Windows installation update mode = %q (written %q), want automatic written explicitly",
			configuration.UpdateMode(), configuration.Updates.Mode)
	}
}
