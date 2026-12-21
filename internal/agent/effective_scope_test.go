package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/worklease"
)

func TestBuildEffectiveScopeContains(t *testing.T) {
	tests := []struct {
		name     string
		remote   []string
		fallback []string
		scanless bool
		host     string
		want     bool
	}{
		{name: "prefix member", remote: []string{"192.168.1.0/24"}, host: "192.168.1.9", want: true},
		{name: "prefix non-member", remote: []string{"192.168.1.0/24"}, host: "192.168.2.9"},
		{name: "non-canonical prefix is masked", remote: []string{"192.168.1.9/24"}, host: "192.168.1.200", want: true},
		{name: "exact address member", remote: []string{"10.0.0.7"}, host: "10.0.0.7", want: true},
		{name: "exact address neighbour", remote: []string{"10.0.0.7"}, host: "10.0.0.8"},
		{name: "fallback is used when the remote list is empty", fallback: []string{"172.16.4.0/24"}, host: "172.16.4.2", want: true},
		{name: "fallback does not match outside", fallback: []string{"172.16.4.0/24"}, host: "192.168.1.9"},
		{name: "remote list replaces the fallback", remote: []string{"192.168.1.0/24"}, fallback: []string{"172.16.4.0/24"}, host: "172.16.4.2"},
		{name: "scanless ignores prefixes", remote: []string{"192.168.1.0/24", "192.168.1.50"}, scanless: true, host: "192.168.1.9"},
		{name: "scanless keeps exact addresses", remote: []string{"192.168.1.0/24", "192.168.1.50"}, scanless: true, host: "192.168.1.50", want: true},
		{name: "IPv4-mapped host inside", remote: []string{"192.168.1.0/24"}, host: "::ffff:192.168.1.9", want: true},
		{name: "IPv4-mapped host outside", remote: []string{"192.168.1.0/24"}, host: "::ffff:192.168.2.9"},
		{name: "IPv6 prefix member", remote: []string{"fd00::/64"}, host: "fd00::5", want: true},
		{name: "IPv6 host with zone", remote: []string{"fd00::/64"}, host: "fd00::5%eth0", want: true},
		{name: "IPv6 host against IPv4 scope", remote: []string{"192.168.1.0/24"}, host: "fd00::5"},
		{name: "IPv4 host against IPv6 scope", remote: []string{"fd00::/64"}, host: "192.168.1.9"},
		{name: "surrounding blanks are ignored", remote: []string{"192.168.1.0/24"}, host: " 192.168.1.9 ", want: true},
		{name: "empty host", remote: []string{"192.168.1.0/24"}, host: ""},
		{name: "host name", remote: []string{"192.168.1.0/24"}, host: "printer.local"},
		{name: "host with a prefix length", remote: []string{"192.168.1.0/24"}, host: "192.168.1.9/24"},
		{name: "empty scope", host: "192.168.1.9"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scope := buildEffectiveScope(test.remote, test.fallback, test.scanless, "open")
			if scope == nil {
				t.Fatal("buildEffectiveScope() = nil")
			}
			if got := scope.contains(test.host); got != test.want {
				t.Fatalf("contains(%q) = %t, want %t", test.host, got, test.want)
			}
		})
	}
}

func TestBuildEffectiveScopeSelectsRemoteOverFallbackAndKeepsPolicy(t *testing.T) {
	remote := []string{"10.1.0.0/24"}
	fallback := []string{"192.168.1.0/24"}

	scope := buildEffectiveScope(remote, fallback, false, "bounded")
	if !slices.Equal(scope.cidrs, remote) || !slices.Equal(scope.remote, remote) || !slices.Equal(scope.fallback, fallback) {
		t.Fatalf("scope = cidrs %v remote %v fallback %v", scope.cidrs, scope.remote, scope.fallback)
	}
	if scope.policy != "bounded" || scope.scanless {
		t.Fatalf("policy = %q scanless = %t", scope.policy, scope.scanless)
	}

	scope = buildEffectiveScope(nil, fallback, true, "locked")
	if !slices.Equal(scope.cidrs, fallback) || len(scope.remote) != 0 {
		t.Fatalf("empty remote list must fall back: cidrs %v remote %v", scope.cidrs, scope.remote)
	}
	if scope.policy != "locked" || !scope.scanless {
		t.Fatalf("policy = %q scanless = %t", scope.policy, scope.scanless)
	}
}

func TestBuildEffectiveScopeIsIndependentOfTheInputSlices(t *testing.T) {
	remote := []string{"192.168.1.0/24"}
	scope := buildEffectiveScope(remote, nil, false, "open")
	remote[0] = "10.0.0.0/8"
	if !scope.contains("192.168.1.9") || scope.contains("10.1.1.1") {
		t.Fatal("snapshot followed a later change of the caller's slice")
	}
	if !slices.Equal(scope.cidrs, []string{"192.168.1.0/24"}) {
		t.Fatalf("scope.cidrs = %v", scope.cidrs)
	}
}

func TestNewStoresEffectiveScopeSnapshot(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	configured := New(&config.Config{DataDir: t.TempDir(), CIDRs: []string{"192.168.1.0/24"}}, nil, nil, "test", log)
	scope := configured.effectiveScope.Load()
	if scope == nil {
		t.Fatal("New() must store an initial scope snapshot so production never reaches the nil branch")
	}
	if !slices.Equal(scope.cidrs, []string{"192.168.1.0/24"}) || !scope.contains("192.168.1.20") || scope.contains("192.168.2.20") {
		t.Fatalf("initial snapshot = %+v", scope)
	}
	if got := configured.effectiveCIDRs(); !slices.Equal(got, []string{"192.168.1.0/24"}) {
		t.Fatalf("effectiveCIDRs() = %v", got)
	}

	interfaces := New(&config.Config{DataDir: t.TempDir()}, nil, nil, "test", log)
	if interfaces.effectiveScope.Load() == nil {
		t.Fatal("New() stored no snapshot for a config without CIDRs")
	}
}

func TestStoreEffectiveScopeLockedKeepsPreviousFallback(t *testing.T) {
	a := newTestAgent(t)
	a.effectiveScope.Store(buildEffectiveScope(nil, []string{"192.168.1.0/24"}, false, "open"))

	a.mu.Lock()
	a.remoteCIDRs = []string{"10.0.0.0/24"}
	a.storeEffectiveScopeLocked()
	a.mu.Unlock()

	scope := a.effectiveScope.Load()
	if !slices.Equal(scope.remote, []string{"10.0.0.0/24"}) || !slices.Equal(scope.cidrs, []string{"10.0.0.0/24"}) {
		t.Fatalf("remote list not stored: %+v", scope)
	}
	if !slices.Equal(scope.fallback, []string{"192.168.1.0/24"}) {
		t.Fatalf("fallback = %v, want the previous snapshot's fallback", scope.fallback)
	}

	a.mu.Lock()
	a.remoteCIDRs = []string{}
	a.storeEffectiveScopeLocked()
	a.mu.Unlock()
	scope = a.effectiveScope.Load()
	if !slices.Equal(scope.cidrs, []string{"192.168.1.0/24"}) || !scope.contains("192.168.1.9") || scope.contains("10.0.0.9") {
		t.Fatalf("an explicit empty remote list must fall back to the local scope: %+v", scope)
	}
}

func TestStoreEffectiveScopeLockedToleratesNilConfig(t *testing.T) {
	a := newTestAgent(t)
	if a.cfg != nil {
		t.Fatal("fixture assumption: newTestAgent leaves cfg nil")
	}
	a.mu.Lock()
	a.remoteCIDRs = []string{"10.0.0.0/24"}
	a.storeEffectiveScopeLocked()
	a.mu.Unlock()

	scope := a.effectiveScope.Load()
	if scope == nil {
		t.Fatal("no snapshot stored")
	}
	if !slices.Equal(scope.cidrs, []string{"10.0.0.0/24"}) || len(scope.fallback) != 0 {
		t.Fatalf("snapshot = %+v, want the remote list and an empty fallback", scope)
	}
	if scope.policy != "" && scope.policy != "open" {
		t.Fatalf("policy = %q, want open", scope.policy)
	}
}

func TestRefreshEffectiveScopeUsesConfiguredRangesAsFallback(t *testing.T) {
	a := newTestAgent(t)
	a.cfg = &config.Config{DataDir: t.TempDir(), CIDRs: []string{"192.168.1.0/24"}}

	scope := a.refreshEffectiveScope()
	if scope == nil || !slices.Equal(scope.cidrs, []string{"192.168.1.0/24"}) {
		t.Fatalf("refreshEffectiveScope() = %+v", scope)
	}
	if a.effectiveScope.Load() != scope {
		t.Fatal("refreshEffectiveScope() must store the snapshot it returns")
	}

	a.cfg.CIDRs = []string{"172.16.4.0/24"}
	if scope = a.refreshEffectiveScope(); !slices.Equal(scope.cidrs, []string{"172.16.4.0/24"}) {
		t.Fatalf("a changed local range was not picked up: %+v", scope)
	}

	a.mu.Lock()
	a.remoteCIDRs = []string{"10.0.0.0/24"}
	a.mu.Unlock()
	scope = a.refreshEffectiveScope()
	if !slices.Equal(scope.cidrs, []string{"10.0.0.0/24"}) || !slices.Equal(scope.fallback, []string{"172.16.4.0/24"}) {
		t.Fatalf("refresh must keep the remote list ahead of the fallback: %+v", scope)
	}
}

func TestApplyRemoteConfigStoresScopeSnapshot(t *testing.T) {
	for _, withConfig := range []bool{true, false} {
		name := "with config"
		if !withConfig {
			name = "nil config"
		}
		t.Run(name, func(t *testing.T) {
			a := newTestAgent(t)
			if withConfig {
				a.cfg = &config.Config{DataDir: t.TempDir(), CIDRs: []string{"192.168.1.0/24"}}
			}

			a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"10.9.8.0/24"}})
			scope := a.effectiveScope.Load()
			if scope == nil || !slices.Equal(scope.cidrs, []string{"10.9.8.0/24"}) {
				t.Fatalf("first cloud list not stored in the snapshot: %+v", scope)
			}
			if got := a.effectiveCIDRs(); !slices.Equal(got, []string{"10.9.8.0/24"}) {
				t.Fatalf("effectiveCIDRs() = %v", got)
			}

			a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"10.9.8.0/24", "10.9.9.0/24"}})
			if got := a.effectiveCIDRs(); !slices.Equal(got, []string{"10.9.8.0/24", "10.9.9.0/24"}) {
				t.Fatalf("changed cloud list not stored in the snapshot: %v", got)
			}
			if !a.inEffectiveScope("10.9.9.5") || a.inEffectiveScope("10.9.7.5") {
				t.Fatal("inEffectiveScope() does not follow the applied cloud list")
			}
		})
	}
}

func TestInEffectiveScopeWithoutSnapshotStillDeniesAlwaysDeniedHosts(t *testing.T) {
	a := newTestAgent(t)
	if a.effectiveScope.Load() != nil {
		t.Fatal("fixture assumption: newTestAgent stores no snapshot")
	}
	for _, host := range []string{"192.168.1.9", "8.8.8.8", "10.0.0.5"} {
		if !a.inEffectiveScope(host) {
			t.Errorf("inEffectiveScope(%q) = false, want true: a nil snapshot skips only the range check", host)
		}
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "169.254.10.10", "0.0.0.0", "255.255.255.255", "::1", "not-an-ip", ""} {
		if a.inEffectiveScope(host) {
			t.Errorf("inEffectiveScope(%q) = true, want false", host)
		}
	}
}

func TestInEffectiveScopeAppliesTheSnapshot(t *testing.T) {
	a := newTestAgent(t)
	a.effectiveScope.Store(buildEffectiveScope([]string{"192.168.1.0/24", "169.254.169.0/24", "127.0.0.0/24"}, nil, false, "open"))

	for _, host := range []string{"192.168.1.9", " 192.168.1.9 ", "::ffff:192.168.1.9"} {
		if !a.inEffectiveScope(host) {
			t.Errorf("inEffectiveScope(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"192.168.2.9", "8.8.8.8", "10.0.0.5", "not-an-ip", ""} {
		if a.inEffectiveScope(host) {
			t.Errorf("inEffectiveScope(%q) = true, want false", host)
		}
	}
	for _, host := range []string{"169.254.169.254", "127.0.0.5"} {
		if a.inEffectiveScope(host) {
			t.Errorf("inEffectiveScope(%q) = true, want false even though the scope lists it", host)
		}
	}
}

func TestBeginTargetWorkAndOwnsTargetRefuseTargetsOutsideTheScope(t *testing.T) {
	a := newTestAgent(t)
	a.effectiveScope.Store(buildEffectiveScope([]string{"192.168.1.0/24"}, nil, false, "open"))

	inside := printeripp.Target{Host: "192.168.1.5"}
	ctx, cancel, err := a.beginTargetWork(context.Background(), inside)
	if err != nil {
		t.Fatalf("beginTargetWork(inside) error = %v", err)
	}
	if ctx == nil || cancel == nil {
		t.Fatal("beginTargetWork(inside) returned no context")
	}
	cancel()
	if !a.ownsTarget(inside) {
		t.Fatal("ownsTarget(inside) = false")
	}

	for _, host := range []string{"8.8.8.8", "10.1.1.5", "169.254.169.254", "127.0.0.1"} {
		outside := printeripp.Target{Host: host}
		ctx, cancel, err := a.beginTargetWork(context.Background(), outside)
		if err == nil {
			cancel()
			t.Errorf("beginTargetWork(%s) succeeded outside the effective scope", host)
			continue
		}
		if !errors.Is(err, worklease.ErrNoLease) {
			t.Errorf("beginTargetWork(%s) error = %v, want one that wraps worklease.ErrNoLease", host, err)
		}
		if ctx != nil || cancel != nil {
			t.Errorf("beginTargetWork(%s) returned a context together with an error", host)
		}
		if a.ownsTarget(outside) {
			t.Errorf("ownsTarget(%s) = true outside the effective scope", host)
		}
	}
}

func TestBeginTargetWorkKeepsTheIPPUSBExemption(t *testing.T) {
	a := newTestAgent(t)
	a.effectiveScope.Store(buildEffectiveScope([]string{"192.168.1.0/24"}, nil, false, "locked"))

	usb, err := printeripp.NewIPPUSBTarget("127.0.0.1", 60042, "/ipp/print", "USB-1", "1234&abcd")
	if err != nil {
		t.Fatalf("NewIPPUSBTarget() error = %v", err)
	}
	_, cancel, err := a.beginTargetWork(context.Background(), usb)
	if err != nil {
		t.Fatalf("beginTargetWork(IPP-USB) error = %v", err)
	}
	cancel()
	if !a.ownsTarget(usb) {
		t.Fatal("ownsTarget(IPP-USB) = false")
	}
}

func TestScopeChangeCancelsWorkAdmittedUnderTheOldScope(t *testing.T) {
	for _, workScopeAlreadyMoved := range []bool{false, true} {
		name := "work scope changes too"
		if workScopeAlreadyMoved {
			name = "only the snapshot changes"
		}
		t.Run(name, func(t *testing.T) {
			a := scopedAgent(t, "192.168.1.0/24")
			if workScopeAlreadyMoved {
				a.mu.Lock()
				a.rememberWorkScope([]string{"192.168.2.0/24"})
				a.mu.Unlock()
			}
			target := printeripp.Target{Host: "192.168.1.5"}
			ctx, cancel, err := a.beginTargetWork(context.Background(), target)
			if err != nil {
				t.Fatalf("beginTargetWork(inside) error = %v", err)
			}
			defer cancel()

			a.applyRemoteConfig(client.RemoteConfig{CIDRs: []string{"192.168.2.0/24"}})
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("work admitted under the old scope kept running after the scope moved away")
			}
			if _, _, err := a.beginTargetWork(context.Background(), target); !errors.Is(err, worklease.ErrNoLease) {
				t.Fatalf("beginTargetWork after the scope change error = %v, want a scope refusal", err)
			}
		})
	}
}

func TestNoCallerComparesTheLeaseErrorWithEquality(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	direct := regexp.MustCompile(`[!=]=\s*worklease\.ErrNoLease|worklease\.ErrNoLease\s*[!=]=`)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(file) //nolint:gosec // package source file
		if err != nil {
			t.Fatal(err)
		}
		if direct.Match(raw) {
			t.Errorf("%s compares worklease.ErrNoLease with ==; use errors.Is", file)
		}
	}
}
