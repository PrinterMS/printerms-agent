package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseScanRanges(t *testing.T) {
	tests := []struct {
		name string
		text string
		want []string
		kind ScanRangeErrorKind
		err  bool
	}{
		{name: "empty", text: "", want: nil},
		{name: "only separators and spaces", text: " , ,, ", want: nil},
		{name: "bare address and cidr", text: "10.20.0.0/24,10.20.1.15", want: []string{"10.20.0.0/24", "10.20.1.15"}},
		{name: "whitespace around items", text: "  10.20.0.0/24 ,\t10.20.1.15  ", want: []string{"10.20.0.0/24", "10.20.1.15"}},
		{name: "canonicalizes to network address", text: "10.20.0.5/24", want: []string{"10.20.0.0/24"}},
		{name: "slash 32 stays a cidr", text: "10.20.0.5/32", want: []string{"10.20.0.5/32"}},
		{name: "slash 16 lower bound", text: "172.16.9.9/16", want: []string{"172.16.0.0/16"}},
		{name: "dedupes after canonicalizing", text: "10.1.1.0/24,10.1.1.7/24,10.1.1.9,10.1.1.9", want: []string{"10.1.1.0/24", "10.1.1.9"}},
		{name: "prefix too broad", text: "10.0.0.0/15", err: true, kind: ScanRangePrefixOutOfBounds},
		{name: "prefix too long", text: "10.0.0.0/33", err: true, kind: ScanRangePrefixOutOfBounds},
		{name: "empty prefix", text: "10.0.0.0/", err: true, kind: ScanRangeInvalid},
		{name: "signed prefix", text: "10.0.0.0/+24", err: true, kind: ScanRangeInvalid},
		{name: "three digit prefix", text: "10.0.0.0/024", err: true, kind: ScanRangeInvalid},
		{name: "second slash", text: "10.0.0.0/24/1", err: true, kind: ScanRangeInvalid},
		{name: "ipv6", text: "fd00::1", err: true, kind: ScanRangeInvalid},
		{name: "ipv6 cidr", text: "fd00::/64", err: true, kind: ScanRangeInvalid},
		{name: "ipv4 mapped ipv6", text: "::ffff:10.0.0.1", err: true, kind: ScanRangeInvalid},
		{name: "hostname", text: "printer.local", err: true, kind: ScanRangeInvalid},
		{name: "leading zero octet", text: "10.0.0.01", err: true, kind: ScanRangeInvalid},
		{name: "octet out of range", text: "10.0.0.256", err: true, kind: ScanRangeInvalid},
		{name: "ip range dash", text: "10.0.0.1-10.0.0.9", err: true, kind: ScanRangeInvalid},
		{name: "loopback", text: "127.0.0.1", err: true, kind: ScanRangeReserved},
		{name: "loopback cidr", text: "127.1.0.0/16", err: true, kind: ScanRangeReserved},
		{name: "multicast", text: "224.0.0.251", err: true, kind: ScanRangeReserved},
		{name: "multicast cidr", text: "239.255.0.0/16", err: true, kind: ScanRangeReserved},
		{name: "unspecified", text: "0.0.0.0", err: true, kind: ScanRangeReserved},
		{name: "unspecified cidr", text: "0.0.0.0/16", err: true, kind: ScanRangeReserved},
		{name: "this network address", text: "0.1.2.3", err: true, kind: ScanRangeReserved},
		{name: "this network cidr", text: "0.20.0.0/16", err: true, kind: ScanRangeReserved},
		{name: "first octet one is fine", text: "1.0.0.0/16", want: []string{"1.0.0.0/16"}},
		{name: "broadcast", text: "255.255.255.255", err: true, kind: ScanRangeReserved},
		{name: "broadcast host cidr", text: "255.255.255.255/32", err: true, kind: ScanRangeReserved},
		{name: "one bad item rejects the list", text: "10.0.0.0/24,nope", err: true, kind: ScanRangeInvalid},
		{name: "too long text", text: strings.Repeat("1", maxScanRangeTextLen+1), err: true, kind: ScanRangeTooMany},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseScanRanges(test.text)
			if test.err {
				var rangeErr *ScanRangeError
				if !errors.As(err, &rangeErr) || rangeErr.Kind != test.kind {
					t.Fatalf("ParseScanRanges(%q) error = %v, want kind %d", test.text, err, test.kind)
				}
				if rangeErr.Hungarian() == "" || rangeErr.Error() == "" {
					t.Fatal("scan range errors must have English and Hungarian wording")
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseScanRanges(%q): %v", test.text, err)
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("ParseScanRanges(%q) = %q, want %q", test.text, got, test.want)
			}
		})
	}
}

func TestParseScanRangesLimitCountsDistinctItems(t *testing.T) {
	items := make([]string, 0, MaxScanRanges+1)
	for index := range MaxScanRanges {
		items = append(items, fmt.Sprintf("10.0.%d.1", index))
	}
	got, err := ParseScanRanges(strings.Join(append(items, items[0]), ","))
	if err != nil || len(got) != MaxScanRanges {
		t.Fatalf("%d distinct items: got %d, err %v", MaxScanRanges, len(got), err)
	}
	items = append(items, "10.1.0.1")
	var rangeErr *ScanRangeError
	if _, err := ParseScanRanges(strings.Join(items, ",")); !errors.As(err, &rangeErr) || rangeErr.Kind != ScanRangeTooMany {
		t.Fatalf("%d distinct items error = %v, want too many", MaxScanRanges+1, err)
	}
}

func TestRequestableScanRangesKeepsOnlyServerAcceptedItems(t *testing.T) {
	got := RequestableScanRanges([]string{" 10.0.0.9/24 ", "10.0.0.0/24", "fd00::/64", "10.0.0.0/8", "192.168.1.20", ""})
	want := []string{"10.0.0.0/24", "192.168.1.20"}
	if !slices.Equal(got, want) {
		t.Fatalf("RequestableScanRanges = %q, want %q", got, want)
	}
	if got := RequestableScanRanges(nil); got != nil {
		t.Fatalf("RequestableScanRanges(nil) = %q, want nil", got)
	}
	many := make([]string, 0, MaxScanRanges+5)
	for index := range MaxScanRanges + 5 {
		many = append(many, fmt.Sprintf("10.0.%d.1", index))
	}
	if got := RequestableScanRanges(many); len(got) != MaxScanRanges {
		t.Fatalf("RequestableScanRanges kept %d items, want %d", len(got), MaxScanRanges)
	}
}

func TestLoadAppliesDCACIDRSOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(path, []byte(`{"server_url":"https://api.printerms.com","cidrs":["192.168.1.0/24"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DCA_CIDRS", " 10.20.0.9/24, 10.20.1.15 ")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := []string{"10.20.0.0/24", "10.20.1.15"}; !slices.Equal(cfg.CIDRs, want) {
		t.Fatalf("CIDRs = %q, want %q", cfg.CIDRs, want)
	}
}

func TestLoadKeepsFileCIDRsWithoutDCACIDRS(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(path, []byte(`{"server_url":"https://api.printerms.com","cidrs":["192.168.1.0/24"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", " , "} {
		t.Setenv("DCA_CIDRS", value)
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load with DCA_CIDRS=%q: %v", value, err)
		}
		if want := []string{"192.168.1.0/24"}; !slices.Equal(cfg.CIDRs, want) {
			t.Fatalf("DCA_CIDRS=%q: CIDRs = %q, want %q", value, cfg.CIDRs, want)
		}
	}
}

func TestLoadRejectsInvalidDCACIDRS(t *testing.T) {
	t.Setenv("DCA_SERVER_URL", "https://api.printerms.com")
	t.Setenv("DCA_DATA_DIR", t.TempDir())
	t.Setenv("DCA_CIDRS", "10.0.0.0/8")
	_, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err == nil || !strings.Contains(err.Error(), "DCA_CIDRS") || !strings.Contains(err.Error(), "/16") {
		t.Fatalf("Load error = %v, want a DCA_CIDRS prefix error", err)
	}
}

func TestLocalScanRuleClasses(t *testing.T) {
	accepted := []struct{ item, want string }{
		{"10.20.0.0/24", "10.20.0.0/24"},
		{"172.16.5.0/24", "172.16.5.0/24"},
		{"192.168.1.0/24", "192.168.1.0/24"},
		{"100.64.0.0/16", "100.64.0.0/16"},
		{"8.8.8.0/24", "8.8.8.0/24"},
		{"8.8.8.8", "8.8.8.8"},
		{"203.0.113.9/24", "203.0.113.0/24"},
	}
	for _, test := range accepted {
		t.Run("accepts "+test.item, func(t *testing.T) {
			got, err := NormalizeScanRanges([]string{test.item})
			if err != nil || !slices.Equal(got, []string{test.want}) {
				t.Fatalf("NormalizeScanRanges(%q) = %q, %v; want %q", test.item, got, err, test.want)
			}
		})
	}
	denied := []struct {
		item string
		kind ScanRangeErrorKind
	}{
		{"127.0.0.1", ScanRangeReserved},
		{"127.1.0.0/16", ScanRangeReserved},
		{"224.0.0.251", ScanRangeReserved},
		{"0.0.0.0/16", ScanRangeReserved},
		{"255.255.255.255", ScanRangeReserved},
		{"169.254.1.0/24", ScanRangeLinkLocal},
		{"169.254.1.5", ScanRangeLinkLocal},
		{"169.254.200.0/24", ScanRangeLinkLocal},
		{"169.254.169.254", ScanRangeMetadata},
		{"169.254.169.254/32", ScanRangeMetadata},
		{"169.254.169.0/24", ScanRangeMetadata},
		{"169.254.0.0/16", ScanRangeMetadata},
		{"100.100.100.200", ScanRangeMetadata},
		{"100.100.0.0/16", ScanRangeMetadata},
	}
	for _, test := range denied {
		t.Run("denies "+test.item, func(t *testing.T) {
			_, err := NormalizeScanRanges([]string{"10.20.0.0/24", test.item})
			var rangeErr *ScanRangeError
			if !errors.As(err, &rangeErr) || rangeErr.Kind != test.kind {
				t.Fatalf("NormalizeScanRanges(%q) error = %v, want kind %d", test.item, err, test.kind)
			}
			if rangeErr.Item != test.item {
				t.Fatalf("error names item %q, want %q", rangeErr.Item, test.item)
			}
		})
	}
}

func TestScanRangeErrorKindsHaveEnglishAndHungarianText(t *testing.T) {
	for _, kind := range []ScanRangeErrorKind{ScanRangeLinkLocal, ScanRangeMetadata, ScanRangePublic} {
		cause := &ScanRangeError{Kind: kind, Item: "203.0.113.0/24"}
		generic := (&ScanRangeError{Kind: ScanRangeInvalid, Item: cause.Item})
		if !strings.Contains(cause.Error(), cause.Item) || !strings.Contains(cause.Hungarian(), cause.Item) {
			t.Fatalf("kind %d: texts must name the item: %q / %q", kind, cause.Error(), cause.Hungarian())
		}
		if cause.Error() == generic.Error() || cause.Hungarian() == generic.Hungarian() {
			t.Fatalf("kind %d falls back to the generic invalid-range text", kind)
		}
		if cause.Error() == cause.Hungarian() {
			t.Fatalf("kind %d has the same English and Hungarian text", kind)
		}
	}
	if text := strings.ToLower((&ScanRangeError{Kind: ScanRangeLinkLocal, Item: "x"}).Hungarian()); !strings.Contains(text, "link-local") {
		t.Fatalf("link-local Hungarian text = %q", text)
	}
}

func TestCloudScanRange(t *testing.T) {
	tests := []struct {
		item      string
		canonical string
		ok        bool
	}{
		{"10.0.0.0/24", "10.0.0.0/24", true},
		{"10.1.2.3/24", "10.1.2.0/24", true},
		{" 192.168.1.0/24 ", "192.168.1.0/24", true},
		{"172.16.0.0/16", "172.16.0.0/16", true},
		{"172.31.255.0/24", "172.31.255.0/24", true},
		{"10.0.0.0/16", "10.0.0.0/16", true},
		{"10.9.9.7", "10.9.9.7", true},
		{"100.64.0.0/16", "100.64.0.0/16", true},
		{"100.127.255.1", "100.127.255.1", true},
		{"fd00:1234::/112", "fd00:1234::/112", true},
		{"fd00::5", "fd00::5", true},
		{"fc00::/112", "fc00::/112", true},
		{"::ffff:10.0.0.1", "10.0.0.1", true},
		{"10.0.0.0/8", "10.0.0.0/8", false},
		{"10.0.0.0/15", "10.0.0.0/15", false},
		{"172.16.0.0/12", "172.16.0.0/12", false},
		{"192.168.0.0/15", "192.168.0.0/15", false},
		{"fd00::/111", "fd00::/111", false},
		{"fc00::/7", "fc00::/7", false},
		{"0.0.0.0/0", "0.0.0.0/0", false},
		{"127.0.0.1", "127.0.0.1", false},
		{"127.0.0.0/16", "127.0.0.0/16", false},
		{"::1", "::1", false},
		{"169.254.1.0/24", "169.254.1.0/24", false},
		{"169.254.169.254", "169.254.169.254", false},
		{"169.254.0.0/16", "169.254.0.0/16", false},
		{"fe80::1", "fe80::1", false},
		{"100.100.100.200", "100.100.100.200", false},
		{"100.100.0.0/16", "100.100.0.0/16", false},
		{"fd00:ec2::254", "fd00:ec2::254", false},
		{"fd00:ec2::/112", "fd00:ec2::/112", false},
		{"224.0.0.1", "224.0.0.1", false},
		{"ff02::1", "ff02::1", false},
		{"0.0.0.0/16", "0.0.0.0/16", false},
		{"0.1.2.3", "0.1.2.3", false},
		{"255.255.255.255", "255.255.255.255", false},
		{"8.8.8.8", "8.8.8.8", false},
		{"8.8.8.1/24", "8.8.8.0/24", false},
		{"2001:4860::/64", "2001:4860::/64", false},
		{"::ffff:8.8.8.8", "8.8.8.8", false},
		{"172.15.255.0/24", "172.15.255.0/24", false},
		{"172.32.0.0/24", "172.32.0.0/24", false},
		{"100.63.255.0/24", "100.63.255.0/24", false},
		{"100.128.0.0/24", "100.128.0.0/24", false},
		{"192.169.0.0/24", "192.169.0.0/24", false},
		{"not-a-cidr", "", false},
		{"", "", false},
		{"10.0.0.0/33", "", false},
		{"10.0.0.0/24/1", "", false},
		{"printer.local", "", false},
		{"10.0.0.1-10.0.0.9", "", false},
	}
	for _, test := range tests {
		t.Run(test.item, func(t *testing.T) {
			canonical, ok, _ := CloudScanRange(test.item)
			if canonical != test.canonical || ok != test.ok {
				t.Fatalf("CloudScanRange(%q) = (%q, %v), want (%q, %v)", test.item, canonical, ok, test.canonical, test.ok)
			}
		})
	}
}

func TestDeniedHost(t *testing.T) {
	denied := []string{
		"127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1",
		"169.254.1.1", "169.254.169.254", "::ffff:169.254.169.254", "fe80::1",
		"100.100.100.200", "fd00:ec2::254",
		"224.0.0.251", "ff02::1",
		"0.0.0.0", "0.1.2.3", "::",
		"255.255.255.255",
	}
	for _, text := range denied {
		if !DeniedHost(netip.MustParseAddr(text)) {
			t.Errorf("DeniedHost(%s) = false, want true", text)
		}
	}
	allowed := []string{"10.0.0.5", "192.168.1.1", "172.16.0.9", "100.64.0.1", "100.100.100.199", "8.8.8.8", "fd00::1", "2001:4860::1"}
	for _, text := range allowed {
		if DeniedHost(netip.MustParseAddr(text)) {
			t.Errorf("DeniedHost(%s) = true, want false", text)
		}
	}
}

func TestRequestableScanRangesDropsPublicAndDeniedItems(t *testing.T) {
	got := RequestableScanRanges([]string{
		"8.8.8.0/24", "10.0.0.0/24", "8.8.8.8", "169.254.1.0/24", "169.254.169.254", "100.100.100.200",
		"100.64.0.0/16", "192.168.1.20", "1.1.1.1/32", "127.0.0.1", "203.0.113.0/24",
	})
	want := []string{"10.0.0.0/24", "100.64.0.0/16", "192.168.1.20"}
	if !slices.Equal(got, want) {
		t.Fatalf("RequestableScanRanges = %q, want %q", got, want)
	}
	if got := RequestableScanRanges([]string{"8.8.8.0/24"}); len(got) != 0 {
		t.Fatalf("RequestableScanRanges of only public space = %q, want nothing", got)
	}
}

func TestLoadRejectsDeniedDCACIDRS(t *testing.T) {
	for _, value := range []string{"169.254.1.0/24", "169.254.169.254", "127.0.0.1", "10.0.0.0/24,100.100.100.200"} {
		t.Setenv("DCA_SERVER_URL", "https://api.printerms.com")
		t.Setenv("DCA_DATA_DIR", t.TempDir())
		t.Setenv("DCA_CIDRS", value)
		_, err := Load(filepath.Join(t.TempDir(), "missing.json"))
		if err == nil || !strings.Contains(err.Error(), "DCA_CIDRS") {
			t.Fatalf("DCA_CIDRS=%q: Load error = %v, want a DCA_CIDRS range error", value, err)
		}
	}
}

func TestLoadKeepsPublicDCACIDRSOnThisBox(t *testing.T) {
	t.Setenv("DCA_SERVER_URL", "https://api.printerms.com")
	t.Setenv("DCA_DATA_DIR", t.TempDir())
	t.Setenv("DCA_CIDRS", "203.0.113.0/24")
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil || !slices.Equal(cfg.CIDRs, []string{"203.0.113.0/24"}) {
		t.Fatalf("public local range = %v, %v; the local allowance may name public space", cfg, err)
	}
}

func TestScanClassifierEdges(t *testing.T) {
	classes := []struct {
		item      string
		canonical string
		class     ScanClass
	}{
		{"::ffff:10.0.0.0/120", "10.0.0.0/24", ScanClassPrivate},
		{"::ffff:8.8.8.0/120", "8.8.8.0/24", ScanClassPublic},
		{"100.64.0.0/16", "100.64.0.0/16", ScanClassCGNAT},
		{"fd00::/112", "fd00::/112", ScanClassULA},
		{"10.0.0.0/8", "10.0.0.0/8", ScanClassTooBroad},
		{"169.254.0.0/16", "169.254.0.0/16", ScanClassMetadata},
		{"100.100.100.0/24", "100.100.100.0/24", ScanClassMetadata},
		{"fe80::/112", "fe80::/112", ScanClassLinkLocal},
		{"ff02::/112", "ff02::/112", ScanClassMulticast},
		{"::/112", "::/112", ScanClassLoopback},
		{"::", "::", ScanClassUnspecified},
		{"255.255.0.0/16", "255.255.0.0/16", ScanClassBroadcast},
		{"fe80::1%eth0", "", ScanClassInvalid},
	}
	for _, test := range classes {
		canonical, class := ClassifyScanItem(test.item)
		if canonical != test.canonical || class != test.class {
			t.Errorf("ClassifyScanItem(%q) = (%q, %s), want (%q, %s)", test.item, canonical, class, test.canonical, test.class)
		}
		if _, ok, cloudClass := CloudScanRange(test.item); ok != class.CloudAllowed() || cloudClass != class {
			t.Errorf("CloudScanRange(%q) disagrees with ClassifyScanItem: ok=%v class=%s", test.item, ok, cloudClass)
		}
	}
	if got := ScanClassLinkLocal.String(); got != "link_local" {
		t.Fatalf("ScanClassLinkLocal.String() = %q", got)
	}
	if got := ScanClass(99).String(); got != "invalid" {
		t.Fatalf("unknown class name = %q", got)
	}
	if ClassifyScanPrefix(netip.Prefix{}) != ScanClassInvalid || !ScanClassInvalid.AlwaysDenied() {
		t.Fatal("an invalid prefix must classify as invalid and be denied")
	}
	if got := ClassifyScanPrefix(netip.MustParsePrefix("::ffff:169.254.169.254/128")); got != ScanClassMetadata {
		t.Fatalf("mapped metadata host class = %s", got)
	}
	if !DeniedHost(netip.Addr{}) || !DeniedHost(netip.MustParseAddr("fe80::1%eth0")) {
		t.Fatal("the zero address and a zoned link-local host must be denied")
	}
	for item, kind := range map[string]ScanRangeErrorKind{"255.255.0.0/16": ScanRangeReserved, "100.100.100.0/24": ScanRangeMetadata} {
		var rangeErr *ScanRangeError
		if _, err := NormalizeScanRanges([]string{item}); !errors.As(err, &rangeErr) || rangeErr.Kind != kind {
			t.Errorf("NormalizeScanRanges(%q) error = %v, want kind %d", item, err, kind)
		}
	}
}
