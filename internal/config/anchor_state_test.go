package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnchorStateRoundTripsValidatedCalendarMonth(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if err := cfg.SaveAnchorMonth("2026-07"); err != nil {
		t.Fatalf("SaveAnchorMonth() error = %v", err)
	}
	got, err := cfg.LoadAnchorMonth()
	if err != nil || got != "2026-07" {
		t.Fatalf("LoadAnchorMonth() = %q, %v", got, err)
	}
}

func TestAnchorStateMissingFileIsNotAnError(t *testing.T) {
	got, err := (&Config{DataDir: t.TempDir()}).LoadAnchorMonth()
	if err != nil || got != "" {
		t.Fatalf("missing LoadAnchorMonth() = %q, %v", got, err)
	}
}

func TestAnchorStateRejectsMalformedAndOversizedFiles(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{name: "malformed month", raw: []byte("2026-13"), want: "YYYY-MM"},
		{name: "trailing data", raw: []byte("2026-07-extra"), want: "YYYY-MM"},
		{name: "oversized", raw: []byte(strings.Repeat("x", maxAnchorStateBytes+1)), want: "exceeds"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{DataDir: t.TempDir()}
			if err := os.WriteFile(cfg.AnchorStatePath(), test.raw, 0o600); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
			if _, err := cfg.LoadAnchorMonth(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("LoadAnchorMonth() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestAnchorStateInvalidSavePreservesPreviousMonth(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if err := cfg.SaveAnchorMonth("2026-07"); err != nil {
		t.Fatalf("initial SaveAnchorMonth() error = %v", err)
	}
	if err := cfg.SaveAnchorMonth("not-a-month"); err == nil {
		t.Fatal("invalid SaveAnchorMonth() unexpectedly succeeded")
	}
	got, err := cfg.LoadAnchorMonth()
	if err != nil || got != "2026-07" {
		t.Fatalf("previous anchor month = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "anchor_state")); err != nil {
		t.Fatalf("anchor state disappeared: %v", err)
	}
}
