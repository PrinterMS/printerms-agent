package discovery

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestHostPlanCoversLargeOverlappingScopes(t *testing.T) {
	plan, errs := NewHostPlan([]string{"10.0.0.0/16", "10.0.20.0/24", "10.0.0.1", "10.1.0.0/24"}, false)
	if len(errs) != 0 || plan.Total != 65534+254 {
		t.Fatalf("plan=%+v errors=%v", plan, errs)
	}
	seen := map[string]bool{}
	offset := uint64(0)
	for rounds := 0; rounds < 20; rounds++ {
		hosts, next := plan.Window(offset, 8192)
		if len(hosts) > 8192 {
			t.Fatal("budget exceeded")
		}
		for _, host := range hosts {
			if seen[host] {
				t.Fatalf("duplicate probe: %s", host)
			}
			seen[host] = true
		}
		offset = next
		if offset == 0 {
			break
		}
	}
	if uint64(len(seen)) != plan.Total || !seen["10.1.0.254"] {
		t.Fatalf("incomplete coverage: %d/%d", len(seen), plan.Total)
	}
}

func TestHostPlanBoundariesAndScanless(t *testing.T) {
	for _, tc := range []struct {
		scopes   []string
		scanless bool
		want     []string
	}{
		{[]string{"10.0.0.0/30", "10.0.0.1/32", "10.0.0.4/31"}, false, []string{"10.0.0.1", "10.0.0.2", "10.0.0.4", "10.0.0.5"}},
		{[]string{"fd00::/64", "fd00::ffff/128", "fd00::1:0/127"}, false, []string{"fd00::ffff", "fd00::1:0", "fd00::1:1"}},
		{[]string{"10.0.0.0/24", "10.0.0.9", "10.0.0.9"}, true, []string{"10.0.0.9"}},
	} {
		plan, errs := NewHostPlan(tc.scopes, tc.scanless)
		got, next := plan.Window(0, 10)
		if len(errs) != 0 || !slices.Equal(got, tc.want) || next != 0 {
			t.Fatalf("%v: got %v, next %d, errors %v", tc.scopes, got, next, errs)
		}
	}
}

func TestHostPlanScopeKeyAndInvalidCheckpoint(t *testing.T) {
	a, _ := NewHostPlan([]string{"10.0.1.0/24", "10.0.0.0/24"}, false)
	b, _ := NewHostPlan([]string{"10.0.0.0/24", "10.0.1.0/24", "10.0.0.1"}, false)
	if a.Key != b.Key {
		t.Fatal("equivalent scope changed checkpoint identity")
	}
	first, _ := a.Window(0, 10)
	reset, _ := a.Window(^uint64(0), 10)
	if !slices.Equal(first, reset) {
		t.Fatal("invalid checkpoint must restart within scope")
	}
	_, errs := NewHostPlan([]string{"10.0.0.0/8", "invalid"}, false)
	if len(errs) != 2 {
		t.Fatalf("rejected scopes=%v", errs)
	}
}

func TestAddHostOffsetCarriesIntoTheNextIPv6Byte(t *testing.T) {
	first := netip.MustParseAddr("fd00::ffff:ffff:ffff:ffff")
	if got := addHostOffset(first, 1).String(); got != "fd00:0:0:1::" {
		t.Fatal(got)
	}
}

func BenchmarkHostPlanLargeEnterprise(b *testing.B) {
	scopes := make([]string, 64)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("10.%d.0.0/16", i)
	}
	b.ReportAllocs()
	for b.Loop() {
		plan, _ := NewHostPlan(scopes, false)
		hosts, _ := plan.Window(3000000, 8192)
		if len(hosts) != 8192 {
			b.Fatal(len(hosts))
		}
	}
}

func TestHostPlanRejectsDeniedHostClasses(t *testing.T) {
	for _, scope := range []string{
		"169.254.169.254", "169.254.169.254/32", "169.254.169.254/24", "169.254.1.0/24", "169.254.0.0/16",
		"127.0.0.1", "127.0.0.0/24", "127.0.0.1/24", "::1", "::ffff:127.0.0.1",
		"100.100.100.200", "224.0.0.251", "0.0.0.0", "255.255.255.255",
	} {
		for _, scanless := range []bool{false, true} {
			if scanless && strings.Contains(scope, "/") {
				continue
			}
			plan, errs := NewHostPlan([]string{scope}, scanless)
			if len(errs) != 1 || plan.Total != 0 {
				t.Errorf("%q (scanless=%v): total=%d errors=%v, want one rejection and no hosts", scope, scanless, plan.Total, errs)
			}
		}
	}
}

func TestHostPlanKeepsPublicAndPrivateHostsBesideDeniedOnes(t *testing.T) {
	plan, errs := NewHostPlan([]string{"10.0.0.0/30", "169.254.169.254", "8.8.8.0/30", "127.0.0.1", "8.8.4.4"}, false)
	if len(errs) != 2 {
		t.Fatalf("rejected scopes = %v, want the metadata and loopback addresses", errs)
	}
	hosts, _ := plan.Window(0, 20)
	want := []string{"8.8.4.4", "8.8.8.1", "8.8.8.2", "10.0.0.1", "10.0.0.2"}
	if !slices.Equal(hosts, want) {
		t.Fatalf("planned hosts = %v, want %v (public ranges are still planned; the scope is already the effective one)", hosts, want)
	}
}

func TestHostPlanRefusesRangesContainingDeniedHostsAndSkipsDNSSDScopes(t *testing.T) {
	plan, errs := NewHostPlan([]string{
		"100.100.100.0/24", "255.255.0.0/16", "fe80::/112", "fd00:ec2::/112",
		"fe80::/64", "fd00::/64", "::ffff:10.0.0.0/126",
	}, false)
	if len(errs) != 4 {
		t.Fatalf("rejected scopes = %v, want the four denied ranges", errs)
	}
	hosts, _ := plan.Window(0, 20)
	if want := []string{"10.0.0.1", "10.0.0.2"}; !slices.Equal(hosts, want) {
		t.Fatalf("planned hosts = %v, want %v (an IPv4-mapped prefix is planned as IPv4)", hosts, want)
	}
	if err := errs[0].Error(); !strings.Contains(err, "100.100.100.0/24") || !strings.Contains(err, "metadata") {
		t.Fatalf("rejection does not name the scope and its class: %q", err)
	}
}
