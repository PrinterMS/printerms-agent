package ledger

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func readEntries(t *testing.T, dir string) []Entry {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, filePrefix+"*"))
	if err != nil {
		t.Fatal(err)
	}
	var entries []Entry
	for _, name := range names {
		file, err := os.Open(name) //nolint:gosec // test temp file
		if err != nil {
			t.Fatal(err)
		}
		var scanner *bufio.Scanner
		if strings.HasSuffix(name, closedSuffix) {
			zr, err := gzip.NewReader(file)
			if err != nil {
				t.Fatal(err)
			}
			scanner = bufio.NewScanner(zr)
		} else {
			scanner = bufio.NewScanner(file)
		}
		scanner.Buffer(make([]byte, 1<<20), 1<<22)
		for scanner.Scan() {
			var entry Entry
			if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			entries = append(entries, entry)
		}
		_ = file.Close()
	}
	return entries
}

func TestLedgerRecordsEveryRequestBeforeItLeavesAndItsResult(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)}
	l := Open(Options{Dir: dir, Enabled: true, MaxBytes: 1 << 30, MaxAge: 30 * 24 * time.Hour, Now: c.Now})
	defer func() { _ = l.Close() }()
	body := []byte(`{"kind":"supplies","supplies":[{"supply_name":"Black Toner SN #"}]}`)
	done, err := l.Record("POST", "/api/v1/dca/telemetry", body)
	if err != nil {
		t.Fatal(err)
	}
	if entries := readEntries(t, dir); len(entries) != 1 || entries[0].Phase != PhaseRequest || string(entries[0].Body) != string(body) ||
		entries[0].Bytes != len(body) || len(entries[0].SHA256) != 64 {
		t.Fatalf("the request must be on disk before it is sent: %+v", entries)
	}
	done(202, nil)
	failed, _ := l.Record("POST", "/api/v1/dca/telemetry", body)
	failed(0, errors.New("dial tcp: connection refused"))
	entries := readEntries(t, dir)
	if len(entries) != 4 || entries[1].Phase != PhaseResult || entries[1].Seq != 1 || entries[1].Status != 202 ||
		entries[3].Error != "dial tcp: connection refused" || l.State() != StateOn {
		t.Fatalf("entries = %+v, state %s", entries, l.State())
	}
}

func TestLedgerRedactsSecretsButKeepsTheirDigest(t *testing.T) {
	cases := map[string]struct{ path, body, want string }{
		"enrollment code": {enrollPath, `{"code":"ENROLL-SECRET","hostname":"host"}`, `{"code":"[redacted]","hostname":"host"}`},
		"device grant": {"/api/v1/dca/device-authorizations", `{"install_ticket":"t","install_token":"i","device_code":"d","user_code":"u","hostname":"h"}`,
			`{"device_code":"[redacted]","hostname":"h","install_ticket":"[redacted]","install_token":"[redacted]","user_code":"[redacted]"}`},
		"failure code stays": {"/api/v1/public/dca/install-link/setup-failure", `{"code":"snmp_blocked"}`, `{"code":"snmp_blocked"}`},
		"alert code stays":   {"/api/v1/dca/telemetry", `{"alerts":[{"code":"SC542","token":"x"}]}`, `{"alerts":[{"code":"SC542","token":"x"}]}`},
		"not json":           {"/x", `not json`, ``},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := string(RedactBody(tc.path, []byte(tc.body))); got != tc.want {
				t.Fatalf("RedactBody = %s, want %s", got, tc.want)
			}
		})
	}
	dir := t.TempDir()
	l := Open(Options{Dir: dir, Enabled: true, MaxBytes: 1 << 30})
	defer func() { _ = l.Close() }()
	body := []byte(`{"code":"ENROLL-SECRET"}`)
	if _, err := l.Record("POST", enrollPath, body); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, l.name)) //nolint:gosec // test temp file
	if err != nil || strings.Contains(string(raw), "ENROLL-SECRET") {
		t.Fatalf("the ledger must never hold the secret: %s, %v", raw, err)
	}
	sum := sha256.Sum256(body)
	if entries := readEntries(t, dir); len(entries) != 1 || entries[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("the digest must be of the body as sent, before redaction: %+v", entries)
	}
}

func TestLedgerRotatesCompressesAndPrunesByAgeAndSize(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	body := []byte(`{"pad":"` + strings.Repeat("x", 600_000) + `"}`)
	l := Open(Options{Dir: dir, Enabled: true, MaxBytes: 3 << 20, MaxAge: 5 * 24 * time.Hour, Now: c.Now})
	for day := range 10 {
		c.now = time.Date(2026, 12, 1+day, 9, 0, 0, 0, time.UTC)
		if _, err := l.Record("POST", "/api/v1/dca/telemetry", body); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	names, _ := filepath.Glob(filepath.Join(dir, filePrefix+"*"))
	var open, closed int
	for _, name := range names {
		stamp, isOpen := partStamp(filepath.Base(name))
		if c.now.Sub(stamp) > 5*24*time.Hour {
			t.Errorf("%s outlived ledger.max_days", filepath.Base(name))
		}
		if isOpen {
			open++
		} else {
			closed++
		}
	}
	if open != 1 || closed == 0 || len(names) > 6 {
		t.Fatalf("parts = %v (open %d, closed %d)", names, open, closed)
	}
	if entries := readEntries(t, dir); len(entries) == 0 || entries[len(entries)-1].Seq != 10 {
		t.Fatalf("compressed parts must stay readable, got %d entries", len(entries))
	}

	small := t.TempDir()
	c.now = time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	l = Open(Options{Dir: small, Enabled: true, MaxBytes: 2 << 20, Now: c.Now})
	for range 12 {
		if _, err := l.Record("POST", "/api/v1/dca/telemetry", body); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	var total int64
	parts, _ := os.ReadDir(small)
	for _, part := range parts {
		info, _ := part.Info()
		total += info.Size()
	}
	if total > 2<<20+int64(len(body))*3 {
		t.Fatalf("ledger holds %d bytes, cap is %d", total, 2<<20)
	}
}

func TestDisabledLedgerPassesAndUnwritableLedgerDegradesOrHolds(t *testing.T) {
	off := Open(Options{Dir: t.TempDir(), Enabled: false})
	if off.State() != StateOff {
		t.Fatalf("state = %s", off.State())
	}
	if done, err := off.Record("POST", "/x", []byte(`{}`)); err != nil || done == nil {
		t.Fatalf("a disabled ledger never holds a request: %v", err)
	}
	var missing *Ledger
	if missing.State() != StateOff {
		t.Fatal("nil ledger is off")
	}
	if _, err := missing.Record("POST", "/x", nil); err != nil {
		t.Fatal(err)
	}

	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	optional := Open(Options{Dir: filepath.Join(blocked, "ledger"), Enabled: true})
	if done, err := optional.Record("POST", "/x", []byte(`{}`)); err != nil || done == nil || optional.State() != StateDegraded {
		t.Fatalf("an optional ledger that cannot write degrades and lets the request go: %v %s", err, optional.State())
	}
	required := Open(Options{Dir: filepath.Join(blocked, "ledger"), Enabled: true, Required: true})
	if _, err := required.Record("POST", "/x", []byte(`{}`)); !errors.Is(err, ErrUnavailable) || required.State() != StateDegraded {
		t.Fatalf("a required ledger that cannot write holds the request: %v %s", err, required.State())
	}
}
