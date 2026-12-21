package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

const fixtureConfigSource = `package config

import "example.com/snmp"

type Config struct {
	// ServerURL has a description in docs-site, not here.
	ServerURL string ` + "`json:\"server_url\"`" + `
	AllowCustom bool ` + "`json:\"allow_custom,omitempty\"`" + `
	InstallToken string ` + "`json:\"-\"`" + `
	Path string ` + "`json:\"-\"`" + `
	Updates UpdateConfig ` + "`json:\"updates,omitempty\"`" + `
	CIDRs []string ` + "`json:\"cidrs\"`" + `
	SNMP SNMPConfig ` + "`json:\"snmp\"`" + `
	IPP IPPConfig ` + "`json:\"ipp\"`" + `
	Intervals Intervals ` + "`json:\"intervals\"`" + `
	Collection CollectionConfig ` + "`json:\"collection,omitzero\"`" + `
}

type CollectionConfig struct {
	Labels *bool ` + "`json:\"labels,omitempty\"`" + `
}

type UpdateConfig struct {
	Mode string ` + "`json:\"mode,omitempty\"`" + `
}

type SNMPConfig struct {
	V3 *snmp.V3Credentials ` + "`json:\"v3,omitempty\"`" + `
	Retries int ` + "`json:\"retries\"`" + `
}

type IPPConfig struct {
	Hosts map[string]HostPolicy ` + "`json:\"hosts,omitempty\"`" + `
}

type HostPolicy struct {
	Pin string ` + "`json:\"pin,omitempty\"`" + `
}

type Intervals struct {
	CountersMinutes int ` + "`json:\"counters_minutes\"`" + `
	Timezone string ` + "`json:\"timezone,omitempty\"`" + `
}

func (c *Config) applyEnv() {
	if v := strings.TrimSpace(os.Getenv("DCA_SERVER_URL")); v != "" {
		c.ServerURL = v
	}
	if strings.TrimSpace(os.Getenv("DCA_ALLOW_CUSTOM")) == "1" {
		c.AllowCustom = true
	}
	if v := strings.TrimSpace(os.Getenv("DCA_INSTALL_TOKEN")); v != "" {
		c.InstallToken = v
	}
	if v := strings.TrimSpace(os.Getenv("DCA_TIMEZONE")); v != "" {
		c.Intervals.Timezone = v
	}
	if v := strings.TrimSpace(os.Getenv("DCA_UPDATE_MODE")); v != "" {
		c.Updates.Mode = strings.ToLower(v)
	}
}

func (c *Config) applyScanRangeEnv() error {
	raw := strings.TrimSpace(os.Getenv("DCA_CIDRS"))
	if raw == "" {
		return nil
	}
	ranges, err := ParseScanRanges(raw)
	if err != nil {
		return err
	}
	if len(ranges) > 0 {
		c.CIDRs = ranges
	}
	return nil
}

func (c *Config) applyCollectionEnv() error {
	if v, err := envSwitch(os.Getenv("DCA_COLLECTION_LABELS")); v != nil || err != nil {
		c.Collection.Labels = v
	}
	return nil
}
`

const fixtureSNMPSource = `package snmp

type V3Credentials struct {
	Username string ` + "`json:\"username\"`" + `
}
`

const fixtureClientSource = `package client

type RemoteConfig struct {
	ControlRequestedAt time.Time ` + "`json:\"-\"`" + `
	Delivery *commanddelivery.Delivery ` + "`json:\"command_delivery,omitempty\"`" + `
	CIDRs []string ` + "`json:\"cidrs,omitempty\"`" + `
	Intervals *RemoteIntervals ` + "`json:\"intervals,omitempty\"`" + `
	Update *RemoteUpdate ` + "`json:\"update,omitempty\"`" + `
	DeviceWalks []RemoteDeviceWalk ` + "`json:\"device_walks,omitempty\"`" + `
}

type RemoteIntervals struct {
	CountersMinutes int ` + "`json:\"counters_minutes,omitempty\"`" + `
	Timezone string ` + "`json:\"timezone,omitempty\"`" + `
}

type RemoteUpdate struct {
	Mode string ` + "`json:\"mode,omitempty\"`" + `
}

type RemoteDeviceWalk struct {
	RequestID string ` + "`json:\"request_id\"`" + `
}
`

type fixtureDefaults struct {
	ServerURL    string
	AllowCustom  bool
	InstallToken string
	Updates      struct{ Mode string }
	CIDRs        []string
	SNMP         struct {
		V3      *struct{ Username string }
		Retries int
	}
	IPP struct {
		Hosts map[string]struct{ Pin string }
	}
	Intervals struct {
		CountersMinutes int
		Timezone        string
	}
	Collection struct {
		Labels *bool
	}
}

func defaultsFixture() fixtureDefaults {
	var defaults fixtureDefaults
	defaults.Updates.Mode = "approval"
	labels := true
	defaults.Collection.Labels = &labels
	defaults.SNMP.Retries = 1
	defaults.Intervals.CountersMinutes = 1440
	return defaults
}

func fixtureSources() sources {
	return sources{Config: fixtureConfigSource, SNMP: fixtureSNMPSource, Client: fixtureClientSource}
}

func fieldsByPath(t *testing.T, built []field) map[string]field {
	t.Helper()
	result := make(map[string]field, len(built))
	for _, entry := range built {
		if _, duplicate := result[entry.Path]; duplicate {
			t.Fatalf("duplicate path %s", entry.Path)
		}
		result[entry.Path] = entry
	}
	return result
}

func TestBuildFieldsWalksEveryLeafInDeclarationOrder(t *testing.T) {
	built, err := buildFields(fixtureSources(), defaultsFixture())
	if err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 0, len(built))
	for _, entry := range built {
		paths = append(paths, entry.Path)
	}
	want := []string{
		"server_url", "allow_custom", "DCA_INSTALL_TOKEN", "updates.mode", "cidrs",
		"snmp.v3.username", "snmp.retries", "ipp.hosts", "ipp.hosts.*.pin",
		"intervals.counters_minutes", "intervals.timezone", "collection.labels",
	}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("paths = %v, want %v", paths, want)
	}
}

func TestBuildFieldsDescribesTypeDefaultEnvAndCloudOverride(t *testing.T) {
	built, err := buildFields(fixtureSources(), defaultsFixture())
	if err != nil {
		t.Fatal(err)
	}
	fields := fieldsByPath(t, built)
	cases := map[string]field{
		"server_url":                 {Path: "server_url", Type: "string", Default: "", Env: []string{"DCA_SERVER_URL"}},
		"allow_custom":               {Path: "allow_custom", Type: "boolean", Default: false, Env: []string{"DCA_ALLOW_CUSTOM"}},
		"DCA_INSTALL_TOKEN":          {Path: "DCA_INSTALL_TOKEN", Type: "string", Default: "", Env: []string{"DCA_INSTALL_TOKEN"}, EnvOnly: true},
		"updates.mode":               {Path: "updates.mode", Type: "string", Default: "approval", Env: []string{"DCA_UPDATE_MODE"}},
		"cidrs":                      {Path: "cidrs", Type: "string[]", Default: []string(nil), Env: []string{"DCA_CIDRS"}, CloudOverride: true},
		"snmp.v3.username":           {Path: "snmp.v3.username", Type: "string", Env: []string{}},
		"snmp.retries":               {Path: "snmp.retries", Type: "integer", Default: 1, Env: []string{}},
		"ipp.hosts":                  {Path: "ipp.hosts", Type: "object", Env: []string{}},
		"ipp.hosts.*.pin":            {Path: "ipp.hosts.*.pin", Type: "string", Env: []string{}},
		"intervals.counters_minutes": {Path: "intervals.counters_minutes", Type: "integer", Default: 1440, Env: []string{}, CloudOverride: true},
		"intervals.timezone":         {Path: "intervals.timezone", Type: "string", Default: "", Env: []string{"DCA_TIMEZONE"}, CloudOverride: true},
		"collection.labels":          {Path: "collection.labels", Type: "boolean", Default: true, Env: []string{"DCA_COLLECTION_LABELS"}},
	}
	for path, want := range cases {
		got, ok := fields[path]
		if !ok {
			t.Errorf("%s missing", path)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %+v, want %+v", path, got, want)
		}
	}
}

// ADR-0058
func TestCloudOverrideIsAnExactJSONPathMatch(t *testing.T) {
	built, err := buildFields(fixtureSources(), defaultsFixture())
	if err != nil {
		t.Fatal(err)
	}
	fields := fieldsByPath(t, built)
	if fields["updates.mode"].CloudOverride {
		t.Error("updates.mode must not be cloud-overridable: RemoteConfig has update.mode, not updates.mode")
	}
	paths, err := cloudPaths(fixtureClientSource)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cidrs", "intervals.counters_minutes", "intervals.timezone", "update.mode", "device_walks", "command_delivery"} {
		if !paths[want] {
			t.Errorf("cloud paths miss %s: %v", want, paths)
		}
	}
	for _, unwanted := range []string{"device_walks.request_id", "updates.mode", "intervals"} {
		if paths[unwanted] {
			t.Errorf("cloud paths must not hold %s", unwanted)
		}
	}
}

func TestEnvMappingReadsEveryEnvFunction(t *testing.T) {
	mapping, err := envMapping(fixtureConfigSource)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"ServerURL":          {"DCA_SERVER_URL"},
		"AllowCustom":        {"DCA_ALLOW_CUSTOM"},
		"InstallToken":       {"DCA_INSTALL_TOKEN"},
		"Intervals.Timezone": {"DCA_TIMEZONE"},
		"Updates.Mode":       {"DCA_UPDATE_MODE"},
		"CIDRs":              {"DCA_CIDRS"},
		"Collection.Labels":  {"DCA_COLLECTION_LABELS"},
	}
	if !reflect.DeepEqual(mapping, want) {
		t.Fatalf("mapping = %v, want %v", mapping, want)
	}
}

func TestBuildFieldsFailsClosedOnFieldsItCannotDescribe(t *testing.T) {
	cases := map[string]struct {
		replace, with, wantError string
	}{
		"a hidden field that is neither skipped nor env-only": {
			"Path string", "Secret string", "Secret",
		},
		"a field without a json tag": {
			"ServerURL string `json:\"server_url\"`", "ServerURL string", "ServerURL",
		},
		"a field type the tool does not know": {
			"ServerURL string `json:\"server_url\"`", "ServerURL chan int `json:\"server_url\"`", "server_url",
		},
		"an embedded field": {
			"ServerURL string `json:\"server_url\"`", "Embedded", "embedded",
		},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			source := fixtureSources()
			if !strings.Contains(source.Config, testCase.replace) {
				t.Fatalf("fixture does not contain %q", testCase.replace)
			}
			source.Config = strings.Replace(source.Config, testCase.replace, testCase.with, 1)
			_, err := buildFields(source, defaultsFixture())
			if err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf("error = %v, want it to name %q", err, testCase.wantError)
			}
		})
	}
}

func TestBuildFieldsRequiresTheEnvFunctions(t *testing.T) {
	source := fixtureSources()
	source.Config = strings.Replace(source.Config, "applyScanRangeEnv", "renamedEnv", 1)
	if _, err := buildFields(source, defaultsFixture()); err == nil || !strings.Contains(err.Error(), "applyScanRangeEnv") {
		t.Fatalf("error = %v, want it to name applyScanRangeEnv", err)
	}
}

func TestBareDefaultsIgnoreTheDCAEnvironment(t *testing.T) {
	t.Setenv("DCA_UPDATE_MODE", "managed")
	t.Setenv("DCA_DATA_DIR", "/from/env")
	t.Setenv("DCA_SERVER_URL", "https://api.printerms.com")
	t.Setenv("UNRELATED_VARIABLE", "kept")
	defaults := bareDefaults()
	if got := defaults.UpdateMode(); got != config.UpdateModeApproval {
		t.Errorf("update mode = %q, want the built-in default", got)
	}
	if defaults.DataDir != "." || defaults.ServerURL != "" {
		t.Errorf("defaults picked up the environment: %+v", defaults)
	}
	if os.Getenv("UNRELATED_VARIABLE") != "kept" {
		t.Error("only DCA_ variables may be cleared")
	}
}

func TestRunWritesADeterministicSnapshot(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		configSourcePath: fixtureConfigSource,
		snmpSourcePath:   fixtureSNMPSource,
		clientSourcePath: fixtureClientSource,
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(root, "nested", "snapshot.json")
	if err := run(root, out, defaultsFixture()); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(out) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	if err := run(root, out, defaultsFixture()); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(out) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("two runs differ")
	}
	var parsed snapshot
	if err := json.Unmarshal(first, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Fields) != 12 || parsed.Fields[0].Path != "server_url" {
		t.Fatalf("snapshot = %+v", parsed)
	}
	if !strings.HasSuffix(string(first), "}\n") {
		t.Fatal("snapshot must end in one newline")
	}
}

func TestRunReportsAMissingSource(t *testing.T) {
	if err := run(t.TempDir(), filepath.Join(t.TempDir(), "x.json"), defaultsFixture()); err == nil {
		t.Fatal("run must fail when the Go sources are missing")
	}
}
