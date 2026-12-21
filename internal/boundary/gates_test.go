package boundary

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const moduleRoot = "../.."

type sourceFile struct {
	rel  string
	file *ast.File
}

func (f sourceFile) imports(path string) (string, bool) {
	for _, spec := range f.file.Imports {
		if value, _ := strconv.Unquote(spec.Path.Value); value == path {
			if spec.Name != nil {
				return spec.Name.Name, true
			}
			return path[strings.LastIndex(path, "/")+1:], true
		}
	}
	return "", false
}

func productionSources(t *testing.T) []sourceFile {
	t.Helper()
	var files []sourceFile
	err := filepath.WalkDir(moduleRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != moduleRoot && (strings.HasPrefix(entry.Name(), ".") || entry.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(moduleRoot, path)
		files = append(files, sourceFile{rel: filepath.ToSlash(rel), file: file})
		return nil
	})
	if err != nil || len(files) < 100 {
		t.Fatalf("read agent sources: %d files, %v", len(files), err)
	}
	return files
}

func appendf(violations []string, format string, args ...any) []string {
	return append(violations, fmt.Sprintf(format, args...))
}

func parsed(t *testing.T, rel, source string) []sourceFile {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), rel, source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return []sourceFile{{rel: rel, file: file}}
}

func checkGate(t *testing.T, gate func([]sourceFile) []string, seeded map[string]string) {
	t.Helper()
	for _, violation := range gate(productionSources(t)) {
		t.Error(violation)
	}
	for rel, source := range seeded {
		if len(gate(parsed(t, rel, source))) == 0 {
			t.Errorf("the gate passed a seeded violation in %s", rel)
		}
	}
}

func selectors(file *ast.File, visit func(pkg, name string, call bool)) {
	calls := map[*ast.SelectorExpr]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
				calls[selector] = true
			}
		}
		return true
	})
	ast.Inspect(file, func(node ast.Node) bool {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg := ""
		if ident, ok := selector.X.(*ast.Ident); ok {
			pkg = ident.Name
		}
		visit(pkg, selector.Sel.Name, calls[selector])
		return true
	})
}

func TestAgentNeverWritesToAPrinter(t *testing.T) {
	checkGate(t, gateNoWrites, map[string]string{
		"internal/snmp/w.go": "package snmp\nimport \"github.com/gosnmp/gosnmp\"\nfunc w(g *gosnmp.GoSNMP) { g.Set(nil) }\n",
		"internal/ipp/o.go":  "package ipp\nimport \"github.com/OpenPrinting/goipp\"\nvar op = goipp.OpPrintJob\n",
	})
}

func gateNoWrites(files []sourceFile) []string {
	var violations []string
	forbiddenPDUs := []string{"SetRequest", "Trap", "SNMPv2Trap", "InformRequest", "Report"}
	for _, src := range files {
		gosnmp, usesSNMP := src.imports("github.com/gosnmp/gosnmp")
		goipp, usesIPP := src.imports("github.com/OpenPrinting/goipp")
		selectors(src.file, func(pkg, name string, call bool) {
			if usesSNMP && call && (name == "Set" || name == "SendTrap") {
				violations = appendf(violations, "%s calls %s on an SNMP session; the agent never writes to a printer or sends a trap", src.rel, name)
			}
			if usesSNMP && pkg == gosnmp && slices.Contains(forbiddenPDUs, name) {
				violations = appendf(violations, "%s names gosnmp.%s; the agent sends no SNMP set, trap, inform or report", src.rel, name)
			}
			if usesIPP && pkg == goipp && strings.HasPrefix(name, "Op") && name != "OpGetPrinterAttributes" {
				violations = appendf(violations, "%s names goipp.%s; Get-Printer-Attributes is the only IPP operation the agent sends", src.rel, name)
			}
		})
	}
	return violations
}

func TestEverySNMPSessionOpensThroughTheBoundaryGuard(t *testing.T) {
	checkGate(t, gateSessions, map[string]string{
		"internal/agent/d.go": "package agent\nimport \"github.com/PrinterMS/printerms-agent/internal/snmp\"\nfunc d() { snmp.Dial(snmp.Config{}) }\n",
	})
}

func gateSessions(files []sourceFile) []string {
	var violations []string
	for _, src := range files {
		if _, ok := src.imports("github.com/gosnmp/gosnmp"); ok && !strings.HasPrefix(src.rel, "internal/snmp/") {
			violations = appendf(violations, "%s imports gosnmp; only internal/snmp may", src.rel)
		}
		snmpName, ok := src.imports("github.com/PrinterMS/printerms-agent/internal/snmp")
		if !ok {
			continue
		}
		selectors(src.file, func(pkg, name string, _ bool) {
			if pkg == snmpName && name == "Dial" && src.rel != "internal/boundary/dial.go" {
				violations = appendf(violations, "%s dials SNMP directly; every SNMP session must open through boundary.DialSNMP", src.rel)
			}
		})
	}
	return violations
}

func TestAgentNeverUsesTheRawPrintPortOrPJL(t *testing.T) {
	checkGate(t, gatePrintPort, map[string]string{
		"internal/agent/p.go": "package agent\nconst port = 9100\n",
	})
}

func gatePrintPort(files []sourceFile) []string {
	var violations []string
	for _, src := range files {
		if strings.HasPrefix(src.rel, "internal/boundary/") {
			continue
		}
		ast.Inspect(src.file, func(node ast.Node) bool {
			lit, ok := node.(*ast.BasicLit)
			if !ok {
				return true
			}
			value := lit.Value
			if lit.Kind == token.STRING {
				value, _ = strconv.Unquote(lit.Value)
			}
			if (lit.Kind == token.INT && value == "9100") || strings.Contains(value, ":9100") ||
				strings.Contains(value, "@PJL") || strings.Contains(value, "\x1b%-12345X") {
				violations = appendf(violations, "%s carries the raw print port or a PJL literal %q; the agent never opens TCP 9100 or sends PJL", src.rel, lit.Value)
			}
			return true
		})
	}
	return violations
}

func TestAgentOpensNoListenerOutsideTheAllowList(t *testing.T) {
	checkGate(t, gateListeners, map[string]string{
		"internal/agent/l.go": "package agent\nimport \"net\"\nfunc l() { net.Listen(\"tcp\", \":0\") }\n",
	})
}

// ADR-0645
var listenerAllowList = map[string]string{
	"internal/discovery/wsd.go": "ephemeral UDP socket for WS-Discovery replies",
}

func gateListeners(files []sourceFile) []string {
	var violations []string
	listeners := []string{"Listen", "ListenTCP", "ListenUDP", "ListenPacket", "ListenUnix", "ListenUnixgram", "ListenIP", "ListenMulticastUDP"}
	servers := []string{"Serve", "ServeTLS", "ListenAndServe", "ListenAndServeTLS"}
	for _, src := range files {
		netName, usesNet := src.imports("net")
		httpName, usesHTTP := src.imports("net/http")
		selectors(src.file, func(pkg, name string, call bool) {
			if !call {
				return
			}
			if (usesNet && pkg == netName && slices.Contains(listeners, name)) || (usesHTTP && pkg == httpName && slices.Contains(servers, name)) {
				if _, ok := listenerAllowList[src.rel]; !ok {
					violations = appendf(violations, "%s opens a listener with %s.%s, which listenerAllowList does not allow", src.rel, pkg, name)
				}
			}
		})
		if _, ok := src.imports("github.com/hashicorp/mdns"); ok && !strings.HasPrefix(src.rel, "internal/discovery/") {
			violations = appendf(violations, "%s imports the mDNS client outside discovery", src.rel)
		}
	}
	return violations
}

func TestAgentReachesTheNetworkOnlyThroughTheEgressAllowList(t *testing.T) {
	checkGate(t, gateEgress, map[string]string{
		"internal/agent/c.go":     "package agent\nimport \"net/http\"\nvar c = &http.Client{}\n",
		"internal/discovery/d.go": "package discovery\nimport \"net\"\nfunc d() { net.DialTimeout(\"tcp\", \"192.0.2.1:80\", 0) }\n",
		"internal/ipp/client.go":  "package ipp\nimport \"net\"\nvar d = &net.Dialer{}\n",
		"internal/agent/h.go":     "package agent\nimport \"net/http\"\nfunc h() { _, _ = http.Get(\"https://example.com\") }\n",
		"internal/agent/t.go":     "package agent\nimport \"crypto/tls\"\nfunc t() { _, _ = tls.Dial(\"tcp\", \"192.0.2.1:443\", nil) }\n",
		"internal/agent/u.go":     "package agent\nconst origin = \"https://telemetry.example.com\"\n",
		"internal/agent/s.go":     "package agent\nconst origin = \"https://status.printerms.com\"\n",
	})
}

type egressSite struct {
	reason string
	via    string
}

// ADR-0655
var egressAllowList = map[string]egressSite{
	"internal/cloudtransport/transport.go": {reason: "the one cloud transport: TLS 1.2 or later, proxy and SPKI pins"},
	"internal/client/transport.go":         {reason: "the API client over the cloud transport", via: "cloudtransport.New"},
	"internal/agentupdate/download.go":     {reason: "update artifacts over the cloud transport", via: "cloudtransport.New"},
	"internal/ipp/client.go":               {reason: "printer IPP through the boundary's port guard", via: "boundary.GuardPrinterDial"},
	"internal/agent/dry_run.go":            {reason: "--dry-run's offline client, whose transport refuses every request"},
}

// ADR-0655
var unlistedHostLiterals = map[string]string{
	"internal/discovery/wsd.go":                                   "SOAP and WS-Discovery namespace names, never dialled",
	"internal/windowsinstaller/identity.go":                       "the staging channel's API origin; customer builds pin api.printerms.com",
	"internal/windowsinstaller/uninstall_registration_windows.go": "support links shown in Windows settings, never dialled",
	"cmd/printerms-update-root/main.go":                           "usage text of an owner-run repository tool",
}

const egressHostsFile = "egress-hosts.txt"

var hostName = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|cloud)\b`)

// ADR-0731
func gateEgress(files []sourceFile) []string {
	var violations []string
	dials := map[string][]string{
		"net":        {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix"},
		"crypto/tls": {"Dial", "DialWithDialer"},
		"net/http":   {"Get", "Head", "Post", "PostForm", "DefaultClient", "DefaultTransport"},
	}
	constructs := map[string][]string{
		"net":        {"Dialer", "Resolver"},
		"crypto/tls": {"Dialer"},
		"net/http":   {"Client", "Transport"},
	}
	listed := egressHosts()
	for _, src := range files {
		site, allowed := egressAllowList[src.rel]
		names := map[string]string{}
		for _, path := range []string{"net", "crypto/tls", "net/http"} {
			if name, ok := src.imports(path); ok {
				names[name] = path
			}
		}
		via := false
		selectors(src.file, func(pkg, name string, call bool) {
			via = via || pkg+"."+name == site.via
			if path, ok := names[pkg]; ok && slices.Contains(dials[path], name) && !allowed {
				violations = appendf(violations, "%s reaches the network with %s.%s outside the egress allow-list", src.rel, pkg, name)
			}
		})
		ast.Inspect(src.file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.CompositeLit:
				if selector, ok := node.Type.(*ast.SelectorExpr); ok {
					if ident, ok := selector.X.(*ast.Ident); ok && slices.Contains(constructs[names[ident.Name]], selector.Sel.Name) && !allowed {
						violations = appendf(violations, "%s builds a %s.%s outside the egress allow-list", src.rel, ident.Name, selector.Sel.Name)
					}
				}
			case *ast.BasicLit:
				if node.Kind != token.STRING || len(listed) == 0 {
					return true
				}
				if _, exempt := unlistedHostLiterals[src.rel]; exempt {
					return true
				}
				value, _ := strconv.Unquote(node.Value)
				for _, host := range hostName.FindAllString(value, -1) {
					if !egressListed(listed, strings.ToLower(host)) {
						violations = appendf(violations, "%s names host %s, which %s does not list", src.rel, host, egressHostsFile)
					}
				}
			}
			return true
		})
		if allowed && site.via != "" && !via {
			violations = appendf(violations, "%s must reach the network through %s", src.rel, site.via)
		}
	}
	if len(listed) == 0 {
		violations = append(violations, egressHostsFile+" is missing or empty")
	}
	return violations
}

// ADR-0731
func egressListed(listed map[string]bool, host string) bool {
	if listed[host] {
		return true
	}
	for entry := range listed {
		if strings.HasSuffix(entry, "."+host) {
			return true
		}
	}
	return false
}

// ADR-0731
func egressHosts() map[string]bool {
	raw, _ := os.ReadFile(filepath.Join(moduleRoot, egressHostsFile))
	hosts := map[string]bool{}
	for _, line := range strings.Fields(strings.ToLower(string(raw))) {
		hosts[line] = true
	}
	return hosts
}

func TestAgentLoadsNoPluginAndRunsNoProgramOutsideTheAllowList(t *testing.T) {
	checkGate(t, gateImports, map[string]string{
		"internal/agent/e.go": "package agent\nimport \"os/exec\"\nvar _ = exec.Command\n",
	})
}

// ADR-0645
var execAllowList = []string{"internal/selfupdate/", "internal/selfremove/", "internal/windowsinstaller/", "internal/tray/"}

func gateImports(files []sourceFile) []string {
	var violations []string
	for _, src := range files {
		for _, spec := range src.file.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			switch {
			case path == "plugin":
				violations = appendf(violations, "%s imports plugin; the agent loads no code at run time", src.rel)
			case strings.Contains(path, "/acquire"):
				violations = appendf(violations, "%s imports %s; meter interpretation runs on the server, never in the agent", src.rel, path)
			case path == "os/exec" && !slices.ContainsFunc(execAllowList, func(prefix string) bool { return strings.HasPrefix(src.rel, prefix) }):
				violations = appendf(violations, "%s imports os/exec outside execAllowList: the installer, update, removal and tray packages", src.rel)
			}
		}
	}
	return violations
}

func TestCompiledBoundaryIsReadOnlyAndConsistent(t *testing.T) {
	pjl := MustOID("1.3.6.1.4.1.2699.1.1")
	for _, root := range V1.StandardRoots {
		if root.Under(pjl) || pjl.Under(root) {
			t.Errorf("standard root %s overlaps the PJL MIB", root)
		}
		for _, deny := range V1.DenyRoots {
			if root.Under(deny) {
				t.Errorf("standard root %s lies under deny root %s", root, deny)
			}
		}
	}
	allowed := func(oid OID) bool {
		var own []EnterpriseRoot
		if pen, ok := V1.penOf(oid); ok {
			own = []EnterpriseRoot{{PEN: pen}}
		}
		return V1.Judge(oid, own) == Allowed
	}
	for name, list := range map[string][]OID{"identity": V1.IdentityOIDs, "binary": V1.BinaryOIDs, "code": V1.CodeOIDs} {
		for _, oid := range list {
			if !allowed(oid) {
				t.Errorf("%s OID %s lies outside the allowed roots", name, oid)
			}
		}
	}
	for _, oid := range V1.RedactedOIDs {
		if !allowed(oid) {
			t.Errorf("redacted OID %s must sit inside an allowed root so its value class applies", oid)
		}
	}
	if !slices.Equal(V1.IPPOperations, []string{"Get-Printer-Attributes"}) {
		t.Errorf("IPP operations = %v; Get-Printer-Attributes must be the only one", V1.IPPOperations)
	}
	for _, op := range V1.SNMPOperations {
		if !slices.Contains([]string{"get", "getnext", "getbulk"}, op) {
			t.Errorf("SNMP operation %q is not a read", op)
		}
	}
	if !slices.ContainsFunc(V1.DeniedPorts, func(p Port) bool { return p.Protocol == "tcp" && p.First <= 9100 && 9100 <= p.Last }) {
		t.Error("TCP 9100 must stay denied")
	}
}
