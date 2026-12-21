package main

import (
	"errors"
	"flag"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
)

func TestParseOptionsDefaults(t *testing.T) {
	opts, err := parseOptions(nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := (options{configPath: "agent.json"}); opts != want {
		t.Fatalf("defaults = %+v, want %+v", opts, want)
	}
}

func TestParseOptionsReadsEveryFlag(t *testing.T) {
	cases := []struct {
		args []string
		want options
	}{
		{[]string{"--config", "x.json"}, options{configPath: "x.json", explicitConfig: true}},
		{[]string{"--config", "agent.json"}, options{configPath: "agent.json", explicitConfig: true}},
		{[]string{"--service", "stop"}, options{svcAction: "stop"}},
		{[]string{"--revoke"}, options{selfRevoke: true}},
		{[]string{"--internal-windows-cleanup", "p"}, options{internalWindowsCleanup: "p"}},
		{[]string{"--retry-dead-letters"}, options{retryDeadLetters: true}},
		{[]string{"--print-data-dir"}, options{printDataDir: true}},
		{[]string{"--activate"}, options{activate: true}},
		{[]string{"--activation-code"}, options{activationCode: true}},
		{[]string{"--privileged-decommission-helper"}, options{privilegedDecommissionHelper: true}},
		{[]string{"--privileged-update-helper"}, options{privilegedUpdateHelper: true}},
		{[]string{"--privileged-update-transaction"}, options{privilegedUpdateTransaction: true}},
		{[]string{"--walk-device", "10.0.0.5"}, options{walkDevice: "10.0.0.5"}},
		{[]string{"--walk-out", "w.json"}, options{walkOut: "w.json"}},
		{[]string{"--check", "10.0.0.0/24"}, options{check: "10.0.0.0/24"}},
		{[]string{"--check-out", "r.html"}, options{checkOut: "r.html"}},
		{[]string{"-version"}, options{showVersion: true}},
	}
	for _, tc := range cases {
		opts, err := parseOptions(tc.args)
		if err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if tc.want.configPath == "" {
			tc.want.configPath = "agent.json"
		}
		if !reflect.DeepEqual(opts, tc.want) {
			t.Fatalf("%v: got %+v, want %+v", tc.args, opts, tc.want)
		}
	}
}

func TestParseOptionsRejectsBadInput(t *testing.T) {
	stderr := os.Stderr
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { os.Stderr = stderr; _ = devNull.Close() }()
	os.Stderr = devNull

	if _, err := parseOptions([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h: %v, want flag.ErrHelp", err)
	}
	for _, args := range [][]string{{"--unknown"}, {"--revoke=maybe"}, {"--config"}} {
		if _, err := parseOptions(args); err == nil || errors.Is(err, flag.ErrHelp) {
			t.Fatalf("%v: %v, want a parse error", args, err)
		}
	}
}

func TestVersionAndCleanupNeedNoConfigAndCheckFlagsSelectTheCheck(t *testing.T) {
	if !(options{showVersion: true}).needsNoConfig() || !(options{internalWindowsCleanup: "x"}).needsNoConfig() || (options{}).needsNoConfig() {
		t.Fatal("needsNoConfig")
	}
	if !(options{check: "a"}).checkMode() || !(options{checkOut: "a"}).checkMode() || (options{}).checkMode() {
		t.Fatal("checkMode")
	}
}

func TestLoadConfigurationSkipsConfigForVersion(t *testing.T) {
	cfg, err := loadConfiguration(options{showVersion: true, configPath: "/nonexistent/agent.json", explicitConfig: true})
	if err != nil || cfg != nil {
		t.Fatalf("cfg=%v err=%v", cfg, err)
	}
}

func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = writer
	code := fn()
	os.Stdout = stdout
	_ = writer.Close()
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return code, string(output)
}

func TestRunPrintsVersion(t *testing.T) {
	code, output := captureStdout(t, func() int { return run(options{showVersion: true}, nil) })
	if code != 0 || output != version+"\n" {
		t.Fatalf("exit=%d output=%q", code, output)
	}
}

func TestRunPrintsDataDir(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	code, output := captureStdout(t, func() int { return run(options{printDataDir: true}, cfg) })
	if code != 0 || output != cfg.DataDir+"\n" {
		t.Fatalf("exit=%d output=%q", code, output)
	}
}

func TestRunPrintsActivationCode(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	if err := deviceauth.WriteStatus(cfg.ActivationStatusPath(), deviceauth.Status{
		State: deviceauth.StatusWaiting, UserCode: "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	code, output := captureStdout(t, func() int { return run(options{activationCode: true}, cfg) })
	if code != 0 || !strings.Contains(output, "ABCD-EFGH") {
		t.Fatalf("exit=%d output=%q", code, output)
	}
}
