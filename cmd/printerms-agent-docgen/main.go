package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

const (
	configSourcePath = "internal/config/config.go"
	snmpSourcePath   = "internal/snmp/gosnmp.go"
	clientSourcePath = "internal/client/client.go"

	configRootStruct = "config.Config"
	cloudRootStruct  = "client.RemoteConfig"

	jsonHidden = "-"
	mapKeyPath = "*"
)

// ADR-0058
var envFunctions = []string{"applyEnv", "applyScanRangeEnv", "applyCollectionEnv"}

var skippedFields = map[string]bool{"Path": true}

// ADR-0058
type field struct {
	Path          string   `json:"path"`
	Type          string   `json:"type"`
	Default       any      `json:"default"`
	Env           []string `json:"env"`
	CloudOverride bool     `json:"cloud_override"`
	EnvOnly       bool     `json:"env_only,omitempty"`
}

type snapshot struct {
	GeneratedBy string  `json:"generated_by"`
	Fields      []field `json:"fields"`
}

type sources struct {
	Config string
	SNMP   string
	Client string
}

func main() {
	root := flag.String("agent-root", ".", "the agent module directory")
	out := flag.String("out", "", "the snapshot file to write")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "printerms-agent-docgen: -out is required")
		os.Exit(2)
	}
	if err := run(*root, *out, bareDefaults()); err != nil {
		fmt.Fprintln(os.Stderr, "printerms-agent-docgen:", err)
		os.Exit(1)
	}
}

func bareDefaults() *config.Config {
	for _, entry := range os.Environ() {
		if name, _, found := strings.Cut(entry, "="); found && strings.HasPrefix(name, "DCA_") {
			_ = os.Unsetenv(name)
		}
	}
	return config.Bare()
}

func run(root, out string, defaults any) error {
	var input sources
	for path, target := range map[string]*string{
		configSourcePath: &input.Config,
		snmpSourcePath:   &input.SNMP,
		clientSourcePath: &input.Client,
	} {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path))) //nolint:gosec // repository path from the operator
		if err != nil {
			return fmt.Errorf("read Go source: %w", err)
		}
		*target = string(raw)
	}
	fields, err := buildFields(input, defaults)
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(snapshot{GeneratedBy: "printerms-agent-docgen", Fields: fields}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode snapshot: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	//nolint:gosec // a committed, public documentation input, not a secret
	if err := os.WriteFile(out, append(encoded, '\n'), 0o644); err != nil {
		return fmt.Errorf("write snapshot: %w", err)
	}
	return nil
}

func buildFields(input sources, defaults any) ([]field, error) {
	structs := structIndex{}
	for pkg, source := range map[string]string{"config": input.Config, "snmp": input.SNMP} {
		if err := structs.add(pkg, source); err != nil {
			return nil, err
		}
	}
	env, err := envMapping(input.Config)
	if err != nil {
		return nil, err
	}
	cloud, err := cloudPaths(input.Client)
	if err != nil {
		return nil, err
	}
	walker := fieldWalker{structs: structs, env: env, cloud: cloud, defaults: reflect.ValueOf(defaults)}
	if err := walker.walk(configRootStruct, "", nil); err != nil {
		return nil, err
	}
	return walker.fields, nil
}

type structIndex map[string]*ast.StructType

func (index structIndex) add(pkg, source string) error {
	file, err := parser.ParseFile(token.NewFileSet(), pkg+".go", source, parser.SkipObjectResolution)
	if err != nil {
		return fmt.Errorf("parse %s source: %w", pkg, err)
	}
	for _, declaration := range file.Decls {
		general, ok := declaration.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range general.Specs {
			if typeSpec, isType := spec.(*ast.TypeSpec); isType {
				if structType, isStruct := typeSpec.Type.(*ast.StructType); isStruct {
					index[pkg+"."+typeSpec.Name.Name] = structType
				}
			}
		}
	}
	return nil
}

func (index structIndex) resolve(expression ast.Expr, pkg string) string {
	var key string
	switch typed := expression.(type) {
	case *ast.Ident:
		key = pkg + "." + typed.Name
	case *ast.SelectorExpr:
		if qualifier, ok := typed.X.(*ast.Ident); ok {
			key = qualifier.Name + "." + typed.Sel.Name
		}
	case *ast.StarExpr:
		return index.resolve(typed.X, pkg)
	}
	if _, known := index[key]; known {
		return key
	}
	return ""
}

type fieldWalker struct {
	structs  structIndex
	env      map[string][]string
	cloud    map[string]bool
	defaults reflect.Value
	fields   []field
}

func (w *fieldWalker) walk(key, prefix string, goChain []string) error {
	pkg, _, _ := strings.Cut(key, ".")
	for _, member := range w.structs[key].Fields.List {
		if len(member.Names) != 1 {
			return fmt.Errorf("%s: an embedded or grouped field cannot be documented", key)
		}
		name := member.Names[0].Name
		chain := append(append([]string{}, goChain...), name)
		jsonName, err := jsonNameOf(member)
		if err != nil {
			return fmt.Errorf("%s.%s: %w", key, name, err)
		}
		if jsonName == jsonHidden {
			if err := w.addHidden(key, name, chain); err != nil {
				return err
			}
			continue
		}
		if err := w.addField(pkg, member.Type, prefix+jsonName, chain); err != nil {
			return err
		}
	}
	return nil
}

func (w *fieldWalker) addHidden(key, name string, chain []string) error {
	if skippedFields[name] {
		return nil
	}
	variables := w.env[strings.Join(chain, ".")]
	if len(variables) != 1 {
		return fmt.Errorf("%s.%s: a json:\"-\" field needs exactly one environment variable or an entry in skippedFields", key, name)
	}
	value, err := w.defaultAt(chain)
	if err != nil {
		return err
	}
	w.fields = append(w.fields, field{Path: variables[0], Type: "string", Default: value, Env: variables, EnvOnly: true})
	return nil
}

func (w *fieldWalker) addField(pkg string, expression ast.Expr, path string, chain []string) error {
	if key := w.structs.resolve(expression, pkg); key != "" {
		return w.walk(key, path+".", chain)
	}
	if mapType, ok := expression.(*ast.MapType); ok {
		if err := w.addLeaf(path, "object", chain); err != nil {
			return err
		}
		key := w.structs.resolve(mapType.Value, pkg)
		if key == "" {
			return fmt.Errorf("%s: unsupported map value type", path)
		}
		return w.walk(key, path+"."+mapKeyPath+".", chain)
	}
	typeName, err := leafType(expression)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return w.addLeaf(path, typeName, chain)
}

func (w *fieldWalker) addLeaf(path, typeName string, chain []string) error {
	value, err := w.defaultAt(chain)
	if err != nil {
		return err
	}
	variables := w.env[strings.Join(chain, ".")]
	if variables == nil {
		variables = []string{}
	}
	w.fields = append(w.fields, field{Path: path, Type: typeName, Default: value, Env: variables, CloudOverride: w.cloud[path]})
	return nil
}

func (w *fieldWalker) defaultAt(chain []string) (any, error) {
	current := w.defaults
	for _, name := range chain {
		for current.Kind() == reflect.Pointer {
			if current.IsNil() {
				return nil, nil
			}
			current = current.Elem()
		}
		if current.Kind() == reflect.Map {
			return nil, nil
		}
		current = current.FieldByName(name)
		if !current.IsValid() {
			return nil, fmt.Errorf("the defaults have no field %s", strings.Join(chain, "."))
		}
	}
	for current.Kind() == reflect.Pointer && !current.IsNil() && current.Elem().Kind() != reflect.Struct {
		current = current.Elem()
	}
	if current.Kind() == reflect.Map && current.Len() == 0 {
		return nil, nil
	}
	return current.Interface(), nil
}

func jsonNameOf(member *ast.Field) (string, error) {
	if member.Tag == nil {
		return "", errors.New("missing json tag")
	}
	raw, err := strconv.Unquote(member.Tag.Value)
	if err != nil {
		return "", fmt.Errorf("unreadable tag: %w", err)
	}
	name, _, _ := strings.Cut(reflect.StructTag(raw).Get("json"), ",")
	if name == "" {
		return "", errors.New("missing json name")
	}
	return name, nil
}

func leafType(expression ast.Expr) (string, error) {
	switch typed := expression.(type) {
	case *ast.Ident:
		switch typed.Name {
		case "string":
			return "string", nil
		case "bool":
			return "boolean", nil
		case "int", "int32", "int64", "uint", "uint16", "uint32", "uint64":
			return "integer", nil
		}
		return "", fmt.Errorf("unsupported type %s", typed.Name)
	case *ast.StarExpr:
		return leafType(typed.X)
	case *ast.ArrayType:
		element, err := leafType(typed.Elt)
		if err != nil {
			return "", err
		}
		return element + "[]", nil
	default:
		return "", fmt.Errorf("unsupported type %T", expression)
	}
}

// ADR-0058
func envMapping(source string) (map[string][]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "config.go", source, parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("parse config source: %w", err)
	}
	mapping := map[string][]string{}
	for _, wanted := range envFunctions {
		declaration := findMethod(file, wanted)
		if declaration == nil {
			return nil, fmt.Errorf("config source has no method %s", wanted)
		}
		receiver := declaration.Recv.List[0].Names[0].Name
		current := ""
		for _, statement := range declaration.Body.List {
			ast.Inspect(statement, func(node ast.Node) bool {
				switch typed := node.(type) {
				case *ast.CallExpr:
					if variable := getenvArgument(typed); variable != "" {
						current = variable
					}
				case *ast.AssignStmt:
					for _, target := range typed.Lhs {
						if chain := selectorChain(target, receiver); chain != "" && current != "" {
							mapping[chain] = append(mapping[chain], current)
						}
					}
				}
				return true
			})
		}
	}
	return mapping, nil
}

func findMethod(file *ast.File, name string) *ast.FuncDecl {
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if ok && function.Name.Name == name && function.Recv != nil && len(function.Recv.List) == 1 && len(function.Recv.List[0].Names) == 1 {
			return function
		}
	}
	return nil
}

func getenvArgument(call *ast.CallExpr) string {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Getenv" || len(call.Args) != 1 {
		return ""
	}
	literal, ok := call.Args[0].(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return ""
	}
	value, err := strconv.Unquote(literal.Value)
	if err != nil {
		return ""
	}
	return value
}

func selectorChain(expression ast.Expr, receiver string) string {
	selector, ok := expression.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if root, isIdent := selector.X.(*ast.Ident); isIdent {
		if root.Name == receiver {
			return selector.Sel.Name
		}
		return ""
	}
	parent := selectorChain(selector.X, receiver)
	if parent == "" {
		return ""
	}
	return parent + "." + selector.Sel.Name
}

// ADR-0058
func cloudPaths(source string) (map[string]bool, error) {
	structs := structIndex{}
	if err := structs.add("client", source); err != nil {
		return nil, err
	}
	if _, ok := structs[cloudRootStruct]; !ok {
		return nil, fmt.Errorf("client source has no %s", cloudRootStruct)
	}
	paths := map[string]bool{}
	if err := collectCloudPaths(structs, cloudRootStruct, "", paths); err != nil {
		return nil, err
	}
	return paths, nil
}

func collectCloudPaths(structs structIndex, key, prefix string, paths map[string]bool) error {
	for _, member := range structs[key].Fields.List {
		if len(member.Names) != 1 {
			return fmt.Errorf("%s: an embedded or grouped field cannot be read", key)
		}
		name, err := jsonNameOf(member)
		if err != nil {
			return fmt.Errorf("%s.%s: %w", key, member.Names[0].Name, err)
		}
		if name == jsonHidden {
			continue
		}
		if nested := structs.resolve(member.Type, "client"); nested != "" {
			if err := collectCloudPaths(structs, nested, prefix+name+".", paths); err != nil {
				return err
			}
			continue
		}
		paths[prefix+name] = true
	}
	return nil
}
