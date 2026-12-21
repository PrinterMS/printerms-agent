package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/devicewalk"
	"github.com/PrinterMS/printerms-agent/internal/evidence"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

const (
	generatedBy    = "printerms-agent-capabilities"
	ManifestFile   = "capabilities.json"
	DictionaryFile = "data-dictionary.json"
	DigestFile     = "internal/evidence/manifest_gen.go"
)

// ADR-0648
var typedRawFields = map[string]reflect.Type{
	"POST /api/v1/dca/telemetry evidence[]": reflect.TypeOf(evidence.Reading{}),
}

type Manifest struct {
	GeneratedBy          string          `json:"generated_by"`
	Digest               string          `json:"digest"`
	BoundaryVersion      int             `json:"boundary_version"`
	Boundary             boundary.Policy `json:"boundary"`
	StringRules          StringRules     `json:"string_rules"`
	CodeOIDRoots         []string        `json:"code_oid_roots"`
	Endpoints            []string        `json:"endpoints"`
	TelemetryKinds       []string        `json:"telemetry_kinds"`
	LocalSwitches        []Switch        `json:"local_switches"`
	DataDictionarySHA256 string          `json:"data_dictionary_sha256"`
}

type StringRules struct {
	LabelHashLength  int    `json:"label_hash_length"`
	MaxLabelBytes    int    `json:"max_label_bytes"`
	MaxCodeTokens    int    `json:"max_code_tokens"`
	Withheld         string `json:"withheld"`
	VocabularySHA256 string `json:"vocabulary_sha256"`
	VocabularyWords  int    `json:"vocabulary_words"`
	LabelKeyFile     string `json:"label_key_file"`
}

type Switch struct {
	Path    string `json:"path"`
	Default any    `json:"default"`
}

type Dictionary struct {
	GeneratedBy string  `json:"generated_by"`
	Fields      []Field `json:"fields"`
}

type Field struct {
	Endpoint string `json:"endpoint"`
	Path     string `json:"path"`
	Type     string `json:"type"`
	Rule     string `json:"rule,omitempty"`
}

type endpoint struct {
	method  string
	literal string
	path    string
	body    any
}

type deviceWalkBody struct {
	AgentVersion string              `json:"agent_version"`
	Stats        devicewalk.Stats    `json:"stats"`
	Fixture      snmpfixture.Fixture `json:"fixture"`
}

// ADR-0647
var endpoints = []endpoint{
	{"POST", "/api/v1/dca/enroll", "/api/v1/dca/enroll", proto.EnrollRequest{}},
	{"POST", "/api/v1/dca/device-authorizations", "/api/v1/dca/device-authorizations", proto.DeviceAuthorizationRequest{}},
	{"POST", "/api/v1/dca/device-authorizations/token", "/api/v1/dca/device-authorizations/token", proto.DeviceAuthorizationTokenRequest{}},
	{"GET", "/api/v1/public/dca/install-link", "/api/v1/public/dca/install-link", nil},
	{"POST", "/api/v1/public/dca/install-link/setup-failure", "/api/v1/public/dca/install-link/setup-failure", client.SetupFailureRequest{}},
	{"GET", "/api/v1/public/dca/node-status", "/api/v1/public/dca/node-status", nil},
	{"POST", "/api/v1/dca/telemetry", "/api/v1/dca/telemetry", proto.TelemetryBatch{}},
	{"POST", "/api/v1/dca/revoke", "/api/v1/dca/revoke", nil},
	{"POST", "/api/v1/dca/decommissioned", "/api/v1/dca/decommissioned", nil},
	{"POST", "/api/v1/dca/update-approval", "/api/v1/dca/update-approval", client.UpdateApprovalRequest{}},
	{"POST", "/api/v1/dca/device-walks/", "/api/v1/dca/device-walks/{request_id}", deviceWalkBody{}},
	{"POST", "/api/v1/dca/device-walks/", "/api/v1/dca/device-walks/{request_id}/failure", client.DeviceWalkFailureRequest{}},
	{"GET", "/api/v1/dca/config", "/api/v1/dca/config", nil},
	{"GET", "/api/v1/dca/evidence-plan", "/api/v1/dca/evidence-plan", nil},
	{"GET", "/api/v1/dca/model-definitions", "/api/v1/dca/model-definitions", nil},
	{"GET", "/api/v1/dca/model-definitions/shadow", "/api/v1/dca/model-definitions/shadow", nil},
	{"GET", "/api/v1/dca/model-definitions-v2", "/api/v1/dca/model-definitions-v2", nil},
	{"GET", "/api/v1/dca/model-definitions-v2/shadow", "/api/v1/dca/model-definitions-v2/shadow", nil},
	{"GET", "/api/v1/dca/update-manifest", "/api/v1/dca/update-manifest", nil},
	{"GET", "/api/v1/dca/update-manifest-v2", "/api/v1/dca/update-manifest-v2", nil},
	{"GET", "/api/v1/dca/update-artifacts/v", "/api/v1/dca/update-artifacts/v{version}/{name}", nil},
}

// ADR-0646
var fieldRules = map[string]string{
	"POST /api/v1/dca/telemetry supplies[].supply_name":                            "mask",
	"POST /api/v1/dca/telemetry statuses[].detail":                                 "mask_alert",
	"POST /api/v1/dca/telemetry statuses[].alerts[].description":                   "mask_alert",
	"POST /api/v1/dca/telemetry alerts[].description":                              "mask_alert",
	"POST /api/v1/dca/telemetry counters[].device.ip":                              "report_printer_address",
	"POST /api/v1/dca/telemetry supplies[].device.ip":                              "report_printer_address",
	"POST /api/v1/dca/telemetry statuses[].device.ip":                              "report_printer_address",
	"POST /api/v1/dca/telemetry alerts[].device.ip":                                "report_printer_address",
	"POST /api/v1/dca/telemetry capabilities[].device.ip":                          "report_printer_address",
	"POST /api/v1/dca/telemetry shadow_counters[].device.ip":                       "report_printer_address",
	"POST /api/v1/dca/telemetry health.unidentified_printers[].ip":                 "report_printer_address",
	"POST /api/v1/dca/telemetry evidence[].device.ip":                              "report_printer_address",
	"POST /api/v1/dca/telemetry evidence[].snapshot.snmp[].s":                      "value_class",
	"POST /api/v1/dca/telemetry evidence[].snapshot.snmp[].l.s":                    "label",
	"POST /api/v1/dca/telemetry evidence[].snapshot.snmp[].c[]":                    "code_tokens",
	"POST /api/v1/dca/telemetry evidence[].snapshot.ipp[].s":                       "value_class",
	"POST /api/v1/dca/enroll code":                                                 "ledger_redacted",
	"POST /api/v1/dca/device-authorizations install_ticket":                        "ledger_redacted",
	"POST /api/v1/dca/device-authorizations install_token":                         "ledger_redacted",
	"POST /api/v1/dca/device-authorizations device_code":                           "ledger_redacted",
	"POST /api/v1/dca/device-authorizations user_code":                             "ledger_redacted",
	"POST /api/v1/dca/device-authorizations/token device_code":                     "ledger_redacted",
	"POST /api/v1/dca/device-walks/{request_id} fixture.walks[].bindings[].string": "walk_profile",
}

func main() {
	root := flag.String("root", ".", "agent module directory")
	diff := flag.Bool("diff", false, "compare two directories holding "+ManifestFile+" and "+DictionaryFile+": -diff OLD NEW")
	release := flag.Bool("release", false, "check the committed manifest of -root against -previous for a release of size -bump")
	previous := flag.String("previous", "", "with -release: directory holding the previous stable release's manifest files (empty when it had none)")
	bump := flag.String("bump", "", "with -release: major, minor or patch")
	changelog := flag.String("changelog", "", "with -release: file holding the release's changelog section; omit for a release candidate")
	flag.Parse()
	var err error
	switch {
	case *diff && flag.NArg() != 2:
		err = errors.New("-diff needs an old and a new directory")
	case *diff:
		err = runDiff(flag.Arg(0), flag.Arg(1), os.Stdout)
	case *release:
		err = runReleaseCheck(*root, *previous, *bump, *changelog, os.Stdout)
	default:
		err = write(*root)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, generatedBy+":", err)
		os.Exit(1)
	}
}

func write(root string) error {
	manifest, dictionary, err := Build(root)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, DigestFile), digestSource(manifest.Digest), 0o644); err != nil { //nolint:gosec // committed source
		return err
	}
	for name, value := range map[string]any{ManifestFile: manifest, DictionaryFile: dictionary} {
		raw, err := encode(value)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, name), raw, 0o644); err != nil { //nolint:gosec // committed, world-readable documentation
			return err
		}
	}
	return nil
}

// ADR-0648
func digestSource(digest string) []byte {
	return []byte("// Code generated by " + generatedBy + ". DO NOT EDIT.\n\npackage evidence\n\nconst ManifestDigest = " + strconv.Quote(digest) + "\n")
}

func encode(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ADR-0647
func Build(root string) (Manifest, Dictionary, error) {
	dictionary, err := buildDictionary()
	if err != nil {
		return Manifest{}, Dictionary{}, err
	}
	rawDictionary, err := encode(dictionary)
	if err != nil {
		return Manifest{}, Dictionary{}, err
	}
	sources, err := scanSources(root)
	if err != nil {
		return Manifest{}, Dictionary{}, err
	}
	if err := sources.checkEndpoints(); err != nil {
		return Manifest{}, Dictionary{}, err
	}
	roots, err := sources.oidRoots()
	if err != nil {
		return Manifest{}, Dictionary{}, err
	}
	sum := sha256.Sum256(rawDictionary)
	manifest := Manifest{
		GeneratedBy: generatedBy, BoundaryVersion: boundary.Version, Boundary: boundary.V1,
		StringRules: StringRules{
			LabelHashLength: boundary.LabelHashLength, MaxLabelBytes: boundary.MaxLabelBytes, MaxCodeTokens: boundary.MaxCodeTokens,
			Withheld: boundary.Withheld, VocabularySHA256: boundary.VocabularyDigest(), VocabularyWords: len(boundary.VocabularyWords()),
			LabelKeyFile: boundary.LabelKeyFile,
		},
		CodeOIDRoots: roots, Endpoints: endpointNames(), TelemetryKinds: sources.kinds,
		LocalSwitches: localSwitches(), DataDictionarySHA256: hex.EncodeToString(sum[:]),
	}
	digest, err := manifestDigest(manifest)
	if err != nil {
		return Manifest{}, Dictionary{}, err
	}
	manifest.Digest = digest
	return manifest, dictionary, nil
}

func manifestDigest(manifest Manifest) (string, error) {
	manifest.Digest = ""
	raw, err := json.Marshal(manifest)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func endpointNames() []string {
	names := make([]string, 0, len(endpoints))
	for _, e := range endpoints {
		names = append(names, e.method+" "+e.path)
	}
	sort.Strings(names)
	return names
}

func localSwitches() []Switch {
	defaults := config.Bare()
	var out []Switch
	for _, group := range []struct {
		prefix string
		value  any
	}{{"collection", defaults.Collection}, {"ledger", defaults.Ledger}} {
		value := reflect.ValueOf(group.value)
		for i := range value.NumField() {
			name, _, _ := strings.Cut(value.Type().Field(i).Tag.Get("json"), ",")
			field := value.Field(i)
			if field.Kind() == reflect.Pointer && !field.IsNil() {
				field = field.Elem()
			}
			out = append(out, Switch{Path: group.prefix + "." + name, Default: field.Interface()})
		}
	}
	return out
}

func buildDictionary() (Dictionary, error) {
	dictionary := Dictionary{GeneratedBy: generatedBy}
	for _, e := range endpoints {
		if e.body == nil {
			continue
		}
		name := e.method + " " + e.path
		var emit func(path, kind string)
		emit = func(path, kind string) {
			if typed, ok := typedRawFields[name+" "+path]; ok && kind == "json" {
				walkType(typed, path, map[reflect.Type]bool{}, emit)
				return
			}
			dictionary.Fields = append(dictionary.Fields, Field{Endpoint: name, Path: path, Type: kind, Rule: fieldRules[name+" "+path]})
		}
		walkType(reflect.TypeOf(e.body), "", map[reflect.Type]bool{}, emit)
	}
	known := map[string]bool{}
	for _, field := range dictionary.Fields {
		known[field.Endpoint+" "+field.Path] = true
	}
	for key := range fieldRules {
		if !known[key] {
			return Dictionary{}, fmt.Errorf("field rule %q names no outbound field", key)
		}
	}
	return dictionary, nil
}

var (
	timeType = reflect.TypeOf(time.Time{})
	rawType  = reflect.TypeOf(json.RawMessage{})
)

func walkType(t reflect.Type, path string, active map[reflect.Type]bool, emit func(path, kind string)) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == timeType:
		emit(path, "time")
		return
	case t == rawType || t.Kind() == reflect.Interface:
		emit(path, "json")
		return
	}
	switch t.Kind() {
	case reflect.Struct:
		if active[t] {
			emit(path, "object")
			return
		}
		active[t] = true
		defer delete(active, t)
		for i := range t.NumField() {
			field := t.Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "-" || !field.IsExported() {
				continue
			}
			if name == "" {
				name = field.Name
			}
			walkType(field.Type, join(path, name), active, emit)
		}
	case reflect.Slice, reflect.Array:
		walkType(t.Elem(), path+"[]", active, emit)
	case reflect.Map:
		walkType(t.Elem(), join(path, "*"), active, emit)
	case reflect.String:
		emit(path, "string")
	case reflect.Bool:
		emit(path, "boolean")
	case reflect.Float32, reflect.Float64:
		emit(path, "number")
	default:
		emit(path, "integer")
	}
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

// ADR-0647
var oidScanExempt = []string{"internal/boundary/", "cmd/printerms-agent-capabilities/", "cmd/printerms-agent-setup/"}

type sources struct {
	apiLiterals []string
	oids        map[string][]string
	kinds       []string
}

func scanSources(root string) (sources, error) {
	found := sources{oids: map[string][]string{}}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if path == root {
				return nil
			}
			if strings.HasPrefix(entry.Name(), ".") || entry.Name() == "testdata" || entry.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		found.scanFile(rel, file)
		return nil
	})
	slices.Sort(found.apiLiterals)
	found.apiLiterals = slices.Compact(found.apiLiterals)
	slices.Sort(found.kinds)
	return found, err
}

func (s *sources) scanFile(rel string, file *ast.File) {
	exempt := false
	for _, prefix := range oidScanExempt {
		exempt = exempt || strings.HasPrefix(rel, prefix)
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.ValueSpec:
			if rel == "internal/proto/proto.go" {
				for i, name := range typed.Names {
					if strings.HasPrefix(name.Name, "Kind") && i < len(typed.Values) {
						if lit, ok := typed.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							value, _ := strconv.Unquote(lit.Value)
							s.kinds = append(s.kinds, value)
						}
					}
				}
			}
		case *ast.BasicLit:
			if typed.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(typed.Value)
			if err != nil {
				return true
			}
			if strings.HasPrefix(value, "/api/") && strings.HasPrefix(rel, "internal/client/") {
				s.apiLiterals = append(s.apiLiterals, value)
			}
			if trimmed := strings.TrimPrefix(value, "."); strings.HasPrefix(trimmed, "1.3.6.1.") && !exempt {
				s.oids[strings.TrimSuffix(trimmed, ".")] = append(s.oids[strings.TrimSuffix(trimmed, ".")], rel)
			}
		}
		return true
	})
}

func (s sources) checkEndpoints() error {
	known := map[string]bool{}
	for _, e := range endpoints {
		known[e.literal] = true
	}
	var unknown []string
	for _, literal := range s.apiLiterals {
		if !known[literal] {
			unknown = append(unknown, literal)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("the client calls endpoints the capability manifest does not list: %v", unknown)
	}
	return nil
}

// ADR-0645
func (s sources) oidRoots() ([]string, error) {
	policy := boundary.V1
	roots := map[string]bool{}
	var outside []string
	for text, files := range s.oids {
		oid, err := boundary.ParseOID(text)
		if err != nil {
			outside = append(outside, fmt.Sprintf("%s (%s, malformed)", text, files[0]))
			continue
		}
		if oid.Equal(policy.EnterpriseRoot) {
			continue
		}
		root, ok := allowedRoot(policy, oid)
		if !ok {
			outside = append(outside, fmt.Sprintf("%s (%s)", text, files[0]))
			continue
		}
		roots[root] = true
	}
	if len(outside) > 0 {
		sort.Strings(outside)
		return nil, fmt.Errorf("agent code names OIDs outside boundary version %d: %v", boundary.Version, outside)
	}
	out := make([]string, 0, len(roots))
	for root := range roots {
		out = append(out, root)
	}
	sort.Strings(out)
	return out, nil
}

// ADR-0736
func allowedRoot(policy boundary.Policy, oid boundary.OID) (string, bool) {
	for _, get := range policy.ExactGets {
		if oid.Equal(get) {
			return get.String(), true
		}
	}
	var own []boundary.EnterpriseRoot
	if oid.Under(policy.EnterpriseRoot) && len(oid) > len(policy.EnterpriseRoot) {
		own = []boundary.EnterpriseRoot{{PEN: oid[len(policy.EnterpriseRoot)]}}
	}
	if verdict := policy.Judge(oid, own); verdict != boundary.Allowed && verdict != boundary.Unlisted {
		return "", false
	}
	for _, root := range policy.StandardRoots {
		if oid.Under(root) {
			return root.String(), true
		}
	}
	return policy.EnterpriseRoot.Append(own[0].PEN).String(), true
}

func load(dir string) (Manifest, Dictionary, error) {
	var manifest Manifest
	var dictionary Dictionary
	for name, target := range map[string]any{ManifestFile: &manifest, DictionaryFile: &dictionary} {
		raw, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // operator-chosen comparison directory
		if err != nil {
			return Manifest{}, Dictionary{}, err
		}
		if err := json.Unmarshal(raw, target); err != nil {
			return Manifest{}, Dictionary{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	return manifest, dictionary, nil
}
