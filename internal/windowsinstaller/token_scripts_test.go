// ADR-0124
package windowsinstaller

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	powershellFunctionStart = regexp.MustCompile(`(?i)^\s*function\s+([A-Za-z0-9_-]+)`)
	powershellContentRead   = regexp.MustCompile(`(?i)\b(Get-Content|ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|gc)\b`)
	powershellTokenMention  = regexp.MustCompile(`(?i)token`)
)

func powershellScripts(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", "..", "scripts", "*.ps1"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no PowerShell scripts found: %v", err)
	}
	scripts := make(map[string]string, len(paths))
	for _, path := range paths {
		raw, err := os.ReadFile(path) //nolint:gosec // repository script under test
		if err != nil {
			t.Fatal(err)
		}
		scripts[filepath.Base(path)] = string(raw)
	}
	return scripts
}

func powershellFunctions(script string) map[string]string {
	bodies := map[string]string{}
	lines := strings.Split(script, "\n")
	for index := 0; index < len(lines); index++ {
		match := powershellFunctionStart.FindStringSubmatch(lines[index])
		if match == nil {
			continue
		}
		depth := 0
		started := false
		var body strings.Builder
		for ; index < len(lines); index++ {
			body.WriteString(lines[index])
			body.WriteString("\n")
			depth += strings.Count(lines[index], "{") - strings.Count(lines[index], "}")
			if strings.Contains(lines[index], "{") {
				started = true
			}
			if started && depth <= 0 {
				break
			}
		}
		bodies[match[1]] = body.String()
	}
	return bodies
}

func TestPowerShellScriptsReadDeviceTokensOnlyThroughATokenHelper(t *testing.T) {
	for name, script := range powershellScripts(t) {
		insideTokenHelper := map[int]bool{}
		lines := strings.Split(script, "\n")
		for helperName, body := range powershellFunctions(script) {
			if !strings.Contains(strings.ToLower(helperName), "token") {
				continue
			}
			start := strings.Index(script, body)
			if start < 0 {
				continue
			}
			first := strings.Count(script[:start], "\n")
			for line := first; line < first+strings.Count(body, "\n"); line++ {
				insideTokenHelper[line] = true
			}
		}
		for index, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || insideTokenHelper[index] {
				continue
			}
			if powershellContentRead.MatchString(line) && powershellTokenMention.MatchString(line) {
				t.Errorf("%s:%d reads a device token file directly; use a helper that accepts plaintext and dpapi:v1: tokens:\n\t%s",
					name, index+1, trimmed)
			}
		}
	}
}

func TestInstallerScriptHasABothFormsTokenHelper(t *testing.T) {
	script := powershellScripts(t)["install.ps1"]
	for name, body := range powershellFunctions(script) {
		if !strings.Contains(strings.ToLower(name), "token") {
			continue
		}
		if strings.Contains(body, "ProtectedData]::Unprotect") &&
			strings.Contains(body, "LocalMachine") &&
			strings.Contains(body, "dpapi:v1:") {
			return
		}
	}
	t.Fatal("install.ps1 has no token helper that unprotects dpapi:v1: tokens with ProtectedData::Unprotect and the LocalMachine scope")
}
