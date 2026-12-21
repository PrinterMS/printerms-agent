package windowsinstaller

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

func TestSetupCatalogParity(t *testing.T) {
	sourceCatalog := setupMessages[displaylanguage.Hungarian]
	parameters := regexp.MustCompile(`%[dswv]|\{[a-zA-Z]+\}`)
	hungarian := regexp.MustCompile(`[áéíóöőúüűÁÉÍÓÖŐÚÜŰ]`)
	for _, language := range displaylanguage.Supported() {
		t.Run(string(language), func(t *testing.T) {
			targetCatalog := setupMessages[language]
			if len(sourceCatalog) != len(targetCatalog) {
				t.Fatalf("Setup keys differ for %q", language)
			}
			for key, source := range sourceCatalog {
				target, exists := targetCatalog[key]
				if !exists || strings.TrimSpace(source) == "" || strings.TrimSpace(target) == "" {
					t.Errorf("missing/empty Setup message: %s", key)
				}
				if !slices.Equal(parameters.FindAllString(source, -1), parameters.FindAllString(target, -1)) {
					t.Errorf("Setup parameters differ: %s", key)
				}
				if language == displaylanguage.English && hungarian.MatchString(target) {
					t.Errorf("Hungarian text in English Setup message: %s", key)
				}
			}
		})
	}
}

func TestSetupSourceUsesCatalogs(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	hungarian := regexp.MustCompile(`[áéíóöőúüűÁÉÍÓÖŐÚÜŰ]`)
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(tree, func(node ast.Node) bool {
			assertSetupDisplaySource(t, path, node)
			if literal, ok := node.(*ast.BasicLit); ok && literal.Kind == token.STRING {
				value, _ := strconv.Unquote(literal.Value)
				if hungarian.MatchString(value) {
					t.Errorf("uncatalogued Setup string in %s: %s", path, value)
				}
			}
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			function, ok := call.Fun.(*ast.Ident)
			if !ok || function.Name != "setupText" || len(call.Args) != 1 {
				return true
			}
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				t.Errorf("Setup display key must be a fixed literal in %s", path)
				return true
			}
			key, _ := strconv.Unquote(literal.Value)
			if _, exists := setupMessages[displaylanguage.English][key]; !exists {
				t.Errorf("unknown Setup key in %s: %s", path, key)
			}
			return true
		})
	}
}

func TestSetupEnglishPreservesSupportCodeAndLiteralData(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "en")
	err := setupError("PMS-I017", setupText("setup.agentActivationDidNotCompleteCheckYourInternetConnection"), errors.New("private-device-token"))
	if !strings.Contains(err.Error(), "Check your internet connection") || !strings.Contains(err.Error(), "PMS-I017") || strings.Contains(err.Error(), "private-device-token") {
		t.Fatalf("unsafe or incomplete Setup error: %v", err)
	}
	message := fmt.Sprintf(setupText("setup.theAgentIsRunningAndConnectedTo"), "Szervezet %s <script>")
	if message != "The agent is running and connected to: Szervezet %s <script>." {
		t.Fatalf("dynamic target was modified: %s", message)
	}
	if !strings.Contains(activationWaitingDetail(), "Networks > New agent") || !strings.Contains(activationWaitingDetail(), "restarting Setup resumes the same activation") {
		t.Fatal("English activation guidance is incomplete")
	}
	if os.Getenv("PRINTERMS_LANGUAGE") != "en" {
		t.Fatal("rendering modified the selected language")
	}
}

func assertSetupDisplaySource(t *testing.T, path string, node ast.Node) {
	t.Helper()
	if field, ok := node.(*ast.KeyValueExpr); ok {
		if name, ok := field.Key.(*ast.Ident); ok && (name.Name == "Title" || name.Name == "Detail" || name.Name == "Message") {
			assertSetupDisplayExpression(t, path, field.Value)
		}
	}
	call, ok := node.(*ast.CallExpr)
	if !ok {
		return
	}
	if name, ok := call.Fun.(*ast.Ident); ok && name.Name == "setupError" && len(call.Args) > 1 {
		assertSetupDisplayExpression(t, path, call.Args[1])
	}
	if method, ok := call.Fun.(*ast.SelectorExpr); ok && (method.Sel.Name == "SetText" || method.Sel.Name == "SetWindowText" || method.Sel.Name == "Text" || method.Sel.Name == "MessageBox") {
		for _, argument := range call.Args {
			assertSetupDisplayExpression(t, path, argument)
		}
	}
}

func assertSetupDisplayExpression(t *testing.T, path string, expression ast.Expr) {
	t.Helper()
	if formatted, ok := expression.(*ast.CallExpr); ok && len(formatted.Args) > 0 {
		if function, ok := formatted.Fun.(*ast.SelectorExpr); ok && function.Sel.Name == "Sprintf" {
			assertSetupDisplayExpression(t, path, formatted.Args[0])
		}
	}
	literal, ok := expression.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return
	}
	value, _ := strconv.Unquote(literal.Value)
	if value != "" && value != "PrinterMS" && value != "English" && value != "Magyar" {
		t.Errorf("Setup display text must use a catalog in %s: %s", path, value)
	}
}
