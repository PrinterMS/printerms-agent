package agent

import (
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/resetstate"
)

func TestPersistBaselinesMigratesLegacySerialToManufacturerScopedIdentity(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}
	a.baselines = map[string]resetstate.Baseline{"SHARED-SERIAL": {Total: 90}}
	a.persistBaselines(map[string]resetstate.Baseline{
		deviceKey("Kyocera", "SHARED-SERIAL"): {Total: 100, Unit: resetstate.UnitImpressions},
	})

	if _, exists := a.baselines["SHARED-SERIAL"]; exists {
		t.Fatal("legacy serial-only baseline remained after scoped refresh")
	}
	got, err := a.cfg.LoadResetBaselines()
	if err != nil || len(got) != 1 || got[deviceKey("Kyocera", "SHARED-SERIAL")].Total != 100 ||
		got[deviceKey("Kyocera", "SHARED-SERIAL")].Unit != resetstate.UnitImpressions {
		t.Fatalf("persisted scoped baseline = %+v, %v", got, err)
	}
}

func TestCanonicalBaselinesRewritesManufacturerCaseAndWhitespaceAliases(t *testing.T) {
	got, err := canonicalBaselines(map[string]resetstate.Baseline{
		" KyOcErA \x00SERIAL-1": {Total: 123}, "SERIAL-2": {Total: 7},
	})
	if err != nil {
		t.Fatalf("canonicalBaselines() error = %v", err)
	}
	if len(got) != 2 || got[deviceKey("KYOCERA", "SERIAL-1")].Total != 123 || got["SERIAL-2"].Total != 7 {
		t.Fatalf("canonicalBaselines() = %+v", got)
	}
	if baseline, ok := baselineForIdentity(got, "KYOCERA", "SERIAL-1"); !ok || baseline.Total != 123 {
		t.Fatalf("baselineForIdentity() = %+v, %t, want 123, true", baseline, ok)
	}
}

func TestCanonicalBaselinesDropsConflictingManufacturerAliases(t *testing.T) {
	got, err := canonicalBaselines(map[string]resetstate.Baseline{
		"Kyocera\x00SERIAL-1": {Total: 100}, " KYOCERA \x00SERIAL-1": {Total: 200}, "Ricoh\x00SERIAL-2": {Total: 5},
	})
	if err == nil {
		t.Fatal("conflicting aliases were accepted")
	}
	if _, ok := baselineForIdentity(got, "kyocera", "SERIAL-1"); ok {
		t.Fatalf("a conflicting alias was kept: %+v", got)
	}
	if len(got) != 1 || got[deviceKey("Ricoh", "SERIAL-2")].Total != 5 {
		t.Fatalf("unrelated baselines were not kept: %+v", got)
	}
}

func TestCanonicalBaselinesPrefersTheCanonicalKeyOverAliases(t *testing.T) {
	for range 20 {
		got, err := canonicalBaselines(map[string]resetstate.Baseline{
			"Kyocera\x00SERIAL-1": {Total: 100}, " KYOCERA \x00SERIAL-1": {Total: 200},
			deviceKey("Kyocera", "SERIAL-1"): {Total: 300},
		})
		if err != nil || len(got) != 1 || got[deviceKey("Kyocera", "SERIAL-1")].Total != 300 {
			t.Fatalf("canonicalBaselines() = %+v, %v, want the canonical 300", got, err)
		}
	}
}

func TestBaselineForIdentityFallsBackToTheLegacySerialOnlyKey(t *testing.T) {
	baselines := map[string]resetstate.Baseline{"SERIAL-1": {Total: 42}}
	if baseline, ok := baselineForIdentity(baselines, "Kyocera", "SERIAL-1"); !ok || baseline.Total != 42 {
		t.Fatalf("baselineForIdentity() = %+v, %t, want 42, true", baseline, ok)
	}
}

func TestNewCanonicalizesStoredBaselineAliases(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	if err := cfg.SaveResetBaselines(map[string]resetstate.Baseline{" KyOcErA \x00SERIAL-1": {Total: 9}}); err != nil {
		t.Fatalf("SaveResetBaselines() error = %v", err)
	}
	a := New(cfg, nil, nil, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if len(a.baselines) != 1 || a.baselines[deviceKey("Kyocera", "SERIAL-1")].Total != 9 {
		t.Fatalf("loaded baselines = %+v", a.baselines)
	}
}

func TestDeviceKeyCanonicalizesOnlyManufacturerIdentity(t *testing.T) {
	if got := deviceKey(" KyOcErA ", " Serial-1 "); got != "kyocera\x00 Serial-1 " {
		t.Fatalf("deviceKey() = %q", got)
	}
}

func TestPersistBaselinesSerializesConcurrentMergesWithoutLosingDevices(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir()}
	a.baselines = map[string]resetstate.Baseline{}
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			a.persistBaselines(map[string]resetstate.Baseline{
				deviceKey("Vendor", baselineTestSerial(index)): {Total: int64(index)},
			})
		}(index)
	}
	wait.Wait()

	got, err := a.cfg.LoadResetBaselines()
	if err != nil {
		t.Fatalf("LoadResetBaselines() error = %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("concurrent persisted baselines = %d, want 32", len(got))
	}
}

func baselineTestSerial(index int) string {
	return fmt.Sprintf("SERIAL-%02d", index)
}
