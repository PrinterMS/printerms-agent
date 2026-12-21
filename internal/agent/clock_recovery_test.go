package agent

import (
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func TestCounterWriteBackSurvivesAFutureLastCounterAt(t *testing.T) {
	now := time.Now().UTC()
	staleTotal, total := int64(100), int64(200)
	d := &device{
		serial: "CLOCK-BACK", lastCounterAt: now.Add(48 * time.Hour),
		lastTotal: &staleTotal, lastCounterFP: "stale",
	}
	result := &counterPollResult{device: d, fp: "fresh", reading: proto.CounterReading{
		CapturedAt: now, Total: &total, TotalUnit: proto.CounterUnitImpressions,
	}}
	if !applyCounterWriteBack(result) {
		t.Fatal("a future lastCounterAt froze the baseline")
	}
	if *d.lastTotal != total || d.lastCounterFP != "fresh" || !d.lastCounterAt.Equal(now) {
		t.Fatalf("write-back = %d %q at %v, want %d fresh at %v", *d.lastTotal, d.lastCounterFP, d.lastCounterAt, total, now)
	}
}

func TestCounterWriteBackNewestFirstKeepsTheNewest(t *testing.T) {
	now := time.Now().UTC()
	older, newest := int64(100), int64(200)
	d := &device{serial: "CLOCK-NORMAL"}
	writeBack := func(at time.Time, total *int64, fp string) bool {
		return applyCounterWriteBack(&counterPollResult{device: d, fp: fp, reading: proto.CounterReading{
			CapturedAt: at, Total: total, TotalUnit: proto.CounterUnitImpressions,
		}})
	}
	if !writeBack(now, &newest, "newest") || writeBack(now.Add(-time.Second), &older, "older") {
		t.Fatal("write-backs were not ordered by capture time")
	}
	if *d.lastTotal != newest || d.lastCounterFP != "newest" || !d.lastCounterAt.Equal(now) {
		t.Fatalf("baseline = %d %q at %v, want the newest", *d.lastTotal, d.lastCounterFP, d.lastCounterAt)
	}
}

func TestReportLocationRetriesAFailedLoad(t *testing.T) {
	const childEnv = "PRINTERMS_TEST_ZONE_RETRY"
	dir := os.Getenv(childEnv)
	if dir == "" {
		dir = t.TempDir()
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v") //nolint:gosec // re-runs this test binary
		child.Env = append(os.Environ(), childEnv+"="+dir, "ZONEINFO="+dir)
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("child test failed: %v\n%s", err, output)
		}
		return
	}

	var logs bytes.Buffer
	a := newTestAgent(t)
	a.log = slog.New(slog.NewTextHandler(&logs, nil))
	a.remoteIntervals.Timezone = "RetryZone"
	for range 3 {
		if got := a.effectiveReportLocation(); got != time.Local {
			t.Fatalf("missing zone location = %v", got)
		}
	}
	header := make([]byte, 44)
	copy(header, "TZif")
	header[39], header[43] = 1, 4
	zone := append(header, 0, 0, 0, 0, 0, 0, 'U', 'T', 'C', 0)
	if err := os.WriteFile(filepath.Join(dir, "RetryZone"), zone, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := a.effectiveReportLocation(); got.String() != "RetryZone" {
		t.Fatalf("failed load was not retried: %v", got)
	}
	if n := bytes.Count(logs.Bytes(), []byte("invalid remote report timezone")); n != 1 {
		t.Fatalf("warnings = %d, want 1", n)
	}
}
