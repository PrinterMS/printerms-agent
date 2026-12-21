package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/client"
)

func TestCommittedCapabilitiesAreCurrent(t *testing.T) {
	manifest, _, err := committed("../..")
	if err != nil {
		t.Fatal(err)
	}
	if digest, _ := manifestDigest(manifest); digest != manifest.Digest || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("digest = %s, recomputed %s", manifest.Digest, digest)
	}
}

func writeSource(t *testing.T, root, rel, body string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnOIDOutsideTheBoundaryFailsTheGate(t *testing.T) {
	for name, oid := range map[string]string{
		"ip address table": "1.3.6.1.2.1.4.20.1.1",
		"PJL MIB":          "1.3.6.1.4.1.2699.1.1.1.1",
		"net-snmp agent":   "1.3.6.1.4.1.8072.1.3",
		"printer name":     "1.3.6.1.2.1.43.5.1.1.16",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeSource(t, root, "internal/snmp/x.go", "package snmp\n\nconst probe = \""+oid+"\"\n")
			found, err := scanSources(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := found.oidRoots(); err == nil || !strings.Contains(err.Error(), oid) {
				t.Fatalf("oidRoots error = %v", err)
			}
		})
	}
	root := t.TempDir()
	writeSource(t, root, "internal/snmp/x.go", "package snmp\n\nconst a, b = \"1.3.6.1.2.1.43.11.1.1.6\", \".1.3.6.1.4.1.367.3.2.1.2.19.1.0\"\n")
	writeSource(t, root, "internal/snmp/x_test.go", "package snmp\n\nconst c = \"1.3.6.1.2.1.4.20.1.1\"\n")
	found, _ := scanSources(root)
	if roots, err := found.oidRoots(); err != nil || !reflect.DeepEqual(roots, []string{"1.3.6.1.2.1.43", "1.3.6.1.4.1.367"}) {
		t.Fatalf("roots = %v, %v", roots, err)
	}
}

func TestAnUnlistedEndpointFailsTheGate(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "internal/client/x.go", "package client\n\nconst p = \"/api/v1/dca/new-upload\"\n")
	found, err := scanSources(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := found.checkEndpoints(); err == nil || !strings.Contains(err.Error(), "/api/v1/dca/new-upload") {
		t.Fatalf("checkEndpoints error = %v", err)
	}
}

func TestDeviceWalkBodyMirrorsTheClientUpload(t *testing.T) {
	names := func(value any) []string {
		var out []string
		typ := reflect.TypeOf(value)
		for i := range typ.NumField() {
			out = append(out, typ.Field(i).Tag.Get("json"))
		}
		return out
	}
	if got, want := names(deviceWalkBody{}), names(client.DeviceWalkUpload{}); !reflect.DeepEqual(got, want) {
		t.Fatalf("device walk dictionary body %v drifted from the client upload %v", got, want)
	}
}

func TestDictionaryMarksMaskedAndAddressFields(t *testing.T) {
	dictionary, err := buildDictionary()
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]string{}
	for _, field := range dictionary.Fields {
		rules[field.Endpoint+" "+field.Path] = field.Rule
	}
	for key, want := range map[string]string{
		"POST /api/v1/dca/telemetry supplies[].supply_name":       "mask",
		"POST /api/v1/dca/telemetry alerts[].description":         "mask_alert",
		"POST /api/v1/dca/telemetry counters[].device.ip":         "report_printer_address",
		"POST /api/v1/dca/enroll code":                            "ledger_redacted",
		"POST /api/v1/dca/telemetry health.boundary_version":      "",
		"POST /api/v1/dca/telemetry health.collection_channels[]": "",
	} {
		if got, ok := rules[key]; !ok || got != want {
			t.Errorf("%s rule = %q (present %v), want %q", key, got, ok, want)
		}
	}
}

func TestDiffClassifiesWideningAndNarrowing(t *testing.T) {
	oldManifest, oldDictionary, err := Build("../..")
	if err != nil {
		t.Fatal(err)
	}
	newManifest, newDictionary := oldManifest, oldDictionary
	newManifest.Boundary.StandardRoots = append(append([]boundary.OID(nil), oldManifest.Boundary.StandardRoots...), boundary.MustOID("1.3.6.1.2.1.99"))
	newManifest.Boundary.DenyRoots = oldManifest.Boundary.DenyRoots[1:]
	newManifest.Boundary.RedactedOIDs = append(append([]boundary.OID(nil), oldManifest.Boundary.RedactedOIDs...), boundary.MustOID("1.3.6.1.2.1.1.9"))
	newManifest.StringRules.VocabularySHA256, newManifest.StringRules.VocabularyWords = "x", oldManifest.StringRules.VocabularyWords+1
	newDictionary.Fields = append(append([]Field(nil), oldDictionary.Fields...), Field{Endpoint: "POST /api/v1/dca/telemetry", Path: "health.new_field", Type: "string"})
	changes := Diff(oldManifest, oldDictionary, newManifest, newDictionary)
	want := []Change{
		{Widened, "boundary.standard_roots", "+1.3.6.1.2.1.99"},
		{Widened, "boundary.deny_roots", "-" + oldManifest.Boundary.DenyRoots[0].String()},
		{Narrowed, "boundary.redacted_oids", "+1.3.6.1.2.1.1.9"},
		{Widened, "outbound_fields", "+POST /api/v1/dca/telemetry health.new_field string"},
		{Widened, "string_rules.vocabulary", ""},
	}
	for _, expected := range want {
		found := false
		for _, change := range changes {
			found = found || (change.Kind == expected.Kind && change.Area == expected.Area && (expected.Item == "" || change.Item == expected.Item))
		}
		if !found {
			t.Errorf("missing %+v in %+v", expected, changes)
		}
	}
	if len(Diff(oldManifest, oldDictionary, oldManifest, oldDictionary)) != 0 {
		t.Fatal("an unchanged manifest must diff empty")
	}
}

func TestTheManifestPublishesTheManufacturerBranchesAndTheirChanges(t *testing.T) {
	var committed Manifest
	raw, err := os.ReadFile(filepath.Join("..", "..", ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &committed); err != nil {
		t.Fatal(err)
	}
	if len(committed.Boundary.ManufacturerBranches) == 0 || !reflect.DeepEqual(committed.Boundary.ManufacturerBranches, boundary.V1.ManufacturerBranches) {
		t.Fatalf("capabilities.json lists manufacturer branches %+v; the compiled boundary lists %+v", committed.Boundary.ManufacturerBranches, boundary.V1.ManufacturerBranches)
	}
	oldManifest, dictionary, err := Build("../..")
	if err != nil {
		t.Fatal(err)
	}
	newManifest := oldManifest
	newManifest.Boundary.ManufacturerBranches = append(slices.Clone(oldManifest.Boundary.ManufacturerBranches[1:]),
		boundary.Manufacturer{PEN: 99999, Branches: []boundary.OID{boundary.MustOID("1.3.6.1.4.1.99999.1")}})
	changes := Diff(oldManifest, dictionary, newManifest, dictionary)
	first := oldManifest.Boundary.ManufacturerBranches[0].Branches[0].String()
	if !slices.Contains(changes, Change{Widened, "boundary.manufacturer_branches", "+1.3.6.1.4.1.99999.1"}) ||
		!slices.Contains(changes, Change{Narrowed, "boundary.manufacturer_branches", "-" + first}) {
		t.Fatalf("changes = %+v", changes)
	}
	previous := oldManifest
	previous.Boundary.ManufacturerBranches = nil
	if changes := Diff(previous, dictionary, oldManifest, dictionary); !slices.Contains(changes, Change{Narrowed, "boundary.manufacturer_branches", "the whole own manufacturer tree -> listed branches only"}) {
		t.Fatalf("against a release that read the whole manufacturer tree the registry is a narrowing: %+v", changes)
	}
}

func TestRunDiffPrintsASummaryBetweenTwoDirectories(t *testing.T) {
	oldDir, newDir := t.TempDir(), t.TempDir()
	copyManifest(t, oldDir)
	copyManifest(t, newDir)
	var out bytes.Buffer
	if err := runDiff(oldDir, newDir, &out); err != nil || !strings.HasPrefix(out.String(), "summary: 0 widened, 0 narrowed, 0 changed") {
		t.Fatalf("diff = %q, %v", out.String(), err)
	}
	if err := runDiff(oldDir, filepath.Join(newDir, "missing"), &out); err == nil {
		t.Fatal("a missing directory must fail")
	}
}
