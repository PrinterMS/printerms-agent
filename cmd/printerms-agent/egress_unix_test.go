//go:build unix

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

const (
	egressPrinter = "192.0.2.10"
	egressFixture = "../../internal/snmp/testdata/corpus/kyocera_taskalfa_3253ci_synthetic.json"
)

var multicastGroups = []string{"224.0.0.251", "ff02::fb", "239.255.255.250", "ff02::c"}

var straceAddress = regexp.MustCompile(`sa_family=AF_INET6?, sin6?_port=htons\((\d+)\),(?: sin6_flowinfo=[^,]*,)? (?:sin_addr=inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)")`)

type snmpPrinter struct {
	pdus []gosnmp.SnmpPDU
}

func loadSNMPPrinter(t *testing.T, path string) *snmpPrinter {
	t.Helper()
	fixture, err := snmpfixture.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	bindings := slices.Clone(fixture.Scalars)
	for _, walk := range fixture.Walks {
		bindings = append(bindings, walk.Bindings...)
	}
	printer := &snmpPrinter{}
	for _, binding := range bindings {
		pdu := gosnmp.SnmpPDU{Name: "." + strings.TrimPrefix(binding.OID, ".")}
		switch binding.Type {
		case "integer":
			pdu.Type, pdu.Value = gosnmp.Integer, int(*binding.Integer)
		case "oid":
			pdu.Type, pdu.Value = gosnmp.ObjectIdentifier, *binding.String
		case "bytes_hex":
			raw, err := hex.DecodeString(*binding.BytesHex)
			if err != nil {
				t.Fatal(err)
			}
			pdu.Type, pdu.Value = gosnmp.OctetString, raw
		default:
			pdu.Type, pdu.Value = gosnmp.OctetString, []byte(*binding.String)
			if _, ok := snmpfixture.OIDValue(*binding.String); ok && strings.HasSuffix(pdu.Name, ".1.3.6.1.2.1.1.2.0") {
				pdu.Type, pdu.Value = gosnmp.ObjectIdentifier, *binding.String
			}
		}
		printer.pdus = append(printer.pdus, pdu)
	}
	slices.SortFunc(printer.pdus, func(a, b gosnmp.SnmpPDU) int { return compareOID(a.Name, b.Name) })
	return printer
}

func compareOID(a, b string) int {
	left, right := strings.Split(strings.Trim(a, "."), "."), strings.Split(strings.Trim(b, "."), ".")
	for i := range min(len(left), len(right)) {
		x, _ := strconv.Atoi(left[i])
		y, _ := strconv.Atoi(right[i])
		if x != y {
			return x - y
		}
	}
	return len(left) - len(right)
}

func (p *snmpPrinter) get(name string) gosnmp.SnmpPDU {
	for _, pdu := range p.pdus {
		if compareOID(pdu.Name, name) == 0 {
			return pdu
		}
	}
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}
}

func (p *snmpPrinter) next(name string) gosnmp.SnmpPDU {
	for _, pdu := range p.pdus {
		if compareOID(pdu.Name, name) > 0 {
			return pdu
		}
	}
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.EndOfMibView}
}

func (p *snmpPrinter) answer(request *gosnmp.SnmpPacket) []gosnmp.SnmpPDU {
	var out []gosnmp.SnmpPDU
	switch request.PDUType {
	case gosnmp.GetRequest:
		for _, variable := range request.Variables {
			out = append(out, p.get(variable.Name))
		}
	case gosnmp.GetNextRequest:
		for _, variable := range request.Variables {
			out = append(out, p.next(variable.Name))
		}
	case gosnmp.GetBulkRequest:
		fixed := min(int(request.NonRepeaters), len(request.Variables))
		for _, variable := range request.Variables[:fixed] {
			out = append(out, p.next(variable.Name))
		}
		cursors := make([]string, 0, len(request.Variables)-fixed)
		for _, variable := range request.Variables[fixed:] {
			cursors = append(cursors, variable.Name)
		}
		for range min(int(request.MaxRepetitions), 50) {
			for i, cursor := range cursors {
				pdu := p.next(cursor)
				out = append(out, pdu)
				cursors[i] = pdu.Name
			}
		}
	}
	return out
}

func (p *snmpPrinter) serve(conn net.PacketConn) {
	decoder := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		request, err := decoder.SnmpDecodePacket(buf[:n])
		if err != nil || request.Version == gosnmp.Version3 {
			continue
		}
		reply := &gosnmp.SnmpPacket{
			Version: request.Version, Community: request.Community, PDUType: gosnmp.GetResponse,
			RequestID: request.RequestID, Variables: p.answer(request),
		}
		if raw, err := reply.MarshalMsg(); err == nil {
			_, _ = conn.WriteTo(raw, from)
		}
	}
}

type fakeCloud struct {
	mu       sync.Mutex
	requests []string
	counters chan struct{}
}

func (c *fakeCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	c.requests = append(c.requests, r.Method+" "+r.URL.Path)
	c.mu.Unlock()
	if r.URL.Path == "/api/v1/dca/telemetry" && strings.Contains(string(body), `"counters":[{`) {
		select {
		case c.counters <- struct{}{}:
		default:
		}
	}
	if r.URL.Path == "/api/v1/dca/evidence-plan" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"role":"active","evidence":true}`))
}

func (c *fakeCloud) seen() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.requests)
}

func parseStrace(t *testing.T, path string) []netip.AddrPort {
	t.Helper()
	file, err := os.Open(path) //nolint:gosec // the test's own trace file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var out []netip.AddrPort
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		matches := straceAddress.FindAllStringSubmatch(scanner.Text(), -1)
		if len(matches) < strings.Count(scanner.Text(), "sa_family=AF_INET") {
			t.Fatalf("the egress gate cannot read the address in %q", scanner.Text())
		}
		for _, match := range matches {
			port, portErr := strconv.ParseUint(match[1], 10, 16)
			address, err := netip.ParseAddr(match[2] + match[3])
			if err != nil || portErr != nil {
				t.Fatalf("unparsed strace address in %q", scanner.Text())
			}
			out = append(out, netip.AddrPortFrom(address.Unmap(), uint16(port)))
		}
	}
	return out
}

func printerPortAllowed(port uint16, loopback bool) bool {
	return slices.ContainsFunc(boundary.V1.PrinterPorts, func(p boundary.Port) bool {
		return p.First <= int(port) && int(port) <= p.Last && p.Loopback == loopback
	})
}

// ADR-0655
func TestEgressStaysInsideTheAllowList(t *testing.T) {
	if os.Getenv("PRINTERMS_EGRESS_GATE") != "1" {
		t.Skip("set PRINTERMS_EGRESS_GATE=1 on Linux with strace, the printer address on lo and ports below 1024 bindable (agent-ci native smoke)")
	}
	tracer, err := exec.LookPath("strace")
	if err != nil {
		t.Fatal("the egress gate needs strace")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "printerms-agent")
	if output, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil { //nolint:gosec // fixed build of this package
		t.Fatalf("build: %v\n%s", err, output)
	}

	printerConn, err := net.ListenPacket("udp4", net.JoinHostPort(egressPrinter, "161"))
	if err != nil {
		t.Fatalf("the fake printer needs UDP 161 on %s (ip address add 192.0.2.10/32 dev lo; sysctl net.ipv4.ip_unprivileged_port_start=0): %v", egressPrinter, err)
	}
	defer func() { _ = printerConn.Close() }()
	go loadSNMPPrinter(t, egressFixture).serve(printerConn)

	cloud := &fakeCloud{counters: make(chan struct{}, 1)}
	server := httptest.NewServer(cloud)
	defer server.Close()
	serverAddress := netip.MustParseAddrPort(server.Listener.Addr().String())

	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "device_token"), []byte("ci-device-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "agent.json")
	config := `{"server_url":"` + server.URL + `","data_dir":"` + data + `","cidrs":["` + egressPrinter + `/32"]}`
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	trace := filepath.Join(dir, "trace.txt")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	agent := exec.CommandContext(ctx, tracer, "-f", "-qq", "-e", "trace=connect,sendto,sendmsg,sendmmsg", "-o", trace, binary, "--config", configPath) //nolint:gosec // the test's own build
	agent.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	agent.Cancel = func() error { return syscall.Kill(-agent.Process.Pid, syscall.SIGKILL) }
	var logs strings.Builder
	agent.Stdout, agent.Stderr = &logs, &logs
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-cloud.counters:
	case <-time.After(90 * time.Second):
		_ = syscall.Kill(-agent.Process.Pid, syscall.SIGKILL)
		_ = agent.Wait()
		t.Fatalf("the agent sent no counters from the fake printer within 90s; requests %v, destinations %v\n%s", cloud.seen(), parseStrace(t, trace), logs.String())
	}
	_ = syscall.Kill(-agent.Process.Pid, syscall.SIGTERM)
	_ = agent.Wait()

	var reachedServer, reachedPrinter bool
	seen := map[netip.AddrPort]bool{}
	for _, d := range parseStrace(t, trace) {
		seen[d] = true
		switch {
		case d == serverAddress:
			reachedServer = true
		case d.Addr().String() == egressPrinter && printerPortAllowed(d.Port(), false):
			reachedPrinter = reachedPrinter || d.Port() == 161
		case slices.Contains(multicastGroups, d.Addr().String()) && printerPortAllowed(d.Port(), false):
		case d.Addr().IsLoopback() && printerPortAllowed(d.Port(), true):
		default:
			t.Errorf("the agent dialled %s, which is neither the configured server, the printer's boundary ports nor a discovery group", d)
		}
	}
	if !reachedServer || !reachedPrinter {
		t.Fatalf("the trace must show the server and the printer (server %v, printer %v): %v", reachedServer, reachedPrinter, seen)
	}
	t.Logf("egress destinations: %v; cloud requests: %v", slices.Collect(maps.Keys(seen)), cloud.seen())
}
