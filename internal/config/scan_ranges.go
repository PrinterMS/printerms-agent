package config

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	// ADR-0139
	MaxScanRanges = 64
	// ADR-0139
	MinScanRangePrefix  = 16
	MaxScanRangePrefix  = 32
	maxScanRangeTextLen = 2048
	// ADR-0139
	MinIPv6ScanRangePrefix = 112
)

// ADR-0139
type ScanClass int

const (
	ScanClassInvalid ScanClass = iota
	ScanClassPrivate
	ScanClassCGNAT
	ScanClassULA
	ScanClassPublic
	ScanClassLoopback
	ScanClassLinkLocal
	ScanClassMulticast
	ScanClassUnspecified
	ScanClassBroadcast
	ScanClassMetadata
	ScanClassTooBroad
)

var scanClassNames = map[ScanClass]string{
	ScanClassInvalid: "invalid", ScanClassPrivate: "private", ScanClassCGNAT: "cgnat", ScanClassULA: "ula",
	ScanClassPublic: "public", ScanClassLoopback: "loopback", ScanClassLinkLocal: "link_local",
	ScanClassMulticast: "multicast", ScanClassUnspecified: "unspecified", ScanClassBroadcast: "broadcast",
	ScanClassMetadata: "metadata", ScanClassTooBroad: "too_broad",
}

func (c ScanClass) String() string {
	if name, ok := scanClassNames[c]; ok {
		return name
	}
	return "invalid"
}

func (c ScanClass) CloudAllowed() bool {
	return c == ScanClassPrivate || c == ScanClassCGNAT || c == ScanClassULA
}

func (c ScanClass) AlwaysDenied() bool {
	switch c {
	case ScanClassInvalid, ScanClassLoopback, ScanClassLinkLocal, ScanClassMulticast,
		ScanClassUnspecified, ScanClassBroadcast, ScanClassMetadata:
		return true
	default:
		return false
	}
}

var (
	// ADR-0139
	scanMetadataHosts = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("fd00:ec2::254"),
	}
	scanLimitedBroadcast = netip.MustParseAddr("255.255.255.255")
	scanIPv6Loopback     = netip.IPv6Loopback()
	scanThisNetwork      = netip.MustParsePrefix("0.0.0.0/8")
	scanCGNAT            = netip.MustParsePrefix("100.64.0.0/10")
)

// ADR-0139
func ClassifyScanItem(item string) (string, ScanClass) {
	value := strings.TrimSpace(item)
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", ScanClassInvalid
		}
		prefix = UnmapScanPrefix(prefix).Masked()
		return prefix.String(), classifyScanPrefix(prefix)
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return "", ScanClassInvalid
	}
	addr = addr.Unmap()
	return addr.String(), classifyScanPrefix(netip.PrefixFrom(addr, addr.BitLen()))
}

// ADR-0139
func CloudScanRange(item string) (canonical string, ok bool, class ScanClass) {
	canonical, class = ClassifyScanItem(item)
	return canonical, class.CloudAllowed(), class
}

// ADR-0139
func ClassifyScanPrefix(prefix netip.Prefix) ScanClass {
	if !prefix.IsValid() {
		return ScanClassInvalid
	}
	return classifyScanPrefix(UnmapScanPrefix(prefix).Masked())
}

// ADR-0139
func DeniedHost(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.WithZone("").Unmap()
	return classifyScanPrefix(netip.PrefixFrom(addr, addr.BitLen())).AlwaysDenied()
}

func UnmapScanPrefix(prefix netip.Prefix) netip.Prefix {
	if addr := prefix.Addr(); addr.Is4In6() && prefix.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
	}
	return prefix
}

// ADR-0139
func classifyScanPrefix(prefix netip.Prefix) ScanClass {
	for _, host := range scanMetadataHosts {
		if prefix.Contains(host) {
			return ScanClassMetadata
		}
	}
	if prefix.Contains(scanLimitedBroadcast) {
		return ScanClassBroadcast
	}
	addr := prefix.Addr()
	if (addr.Is4() && prefix.Bits() < MinScanRangePrefix) || (addr.Is6() && prefix.Bits() < MinIPv6ScanRangePrefix) {
		return ScanClassTooBroad
	}
	switch {
	case prefix.Contains(scanIPv6Loopback):
		return ScanClassLoopback
	case addr.IsUnspecified() || scanThisNetwork.Contains(addr):
		return ScanClassUnspecified
	case addr.IsLoopback():
		return ScanClassLoopback
	case addr.IsLinkLocalUnicast():
		return ScanClassLinkLocal
	case addr.IsMulticast():
		return ScanClassMulticast
	case scanCGNAT.Contains(addr):
		return ScanClassCGNAT
	case addr.IsPrivate() && addr.Is4():
		return ScanClassPrivate
	case addr.IsPrivate():
		return ScanClassULA
	default:
		return ScanClassPublic
	}
}

type ScanRangeErrorKind int

const (
	ScanRangeInvalid ScanRangeErrorKind = iota
	ScanRangePrefixOutOfBounds
	ScanRangeReserved
	ScanRangeTooMany
	ScanRangeLinkLocal
	ScanRangeMetadata
	ScanRangePublic
)

type ScanRangeError struct {
	Kind ScanRangeErrorKind
	Item string
}

func (e *ScanRangeError) Error() string {
	switch e.Kind {
	case ScanRangePrefixOutOfBounds:
		return fmt.Sprintf("scan range %q must use a prefix between /%d and /%d", e.Item, MinScanRangePrefix, MaxScanRangePrefix)
	case ScanRangeReserved:
		return fmt.Sprintf("scan range %q is a loopback (127.0.0.0/8), multicast (224.0.0.0/4), 0.0.0.0/8 or broadcast address and cannot be scanned", e.Item)
	case ScanRangeLinkLocal:
		return fmt.Sprintf("scan range %q is a link-local address (169.254.0.0/16) and cannot be scanned", e.Item)
	case ScanRangeMetadata:
		return fmt.Sprintf("scan range %q is or contains a cloud metadata address (169.254.169.254, 100.100.100.200) and cannot be scanned", e.Item)
	case ScanRangePublic:
		return fmt.Sprintf("scan range %q is a public address and cannot be set from the cloud; list it in agent.json cidrs on this computer instead", e.Item)
	case ScanRangeTooMany:
		return fmt.Sprintf("at most %d scan ranges may be requested", MaxScanRanges)
	default:
		return fmt.Sprintf("scan range %q must be an IPv4 address or an IPv4 CIDR", e.Item)
	}
}

func (e *ScanRangeError) Hungarian() string {
	switch e.Kind {
	case ScanRangePrefixOutOfBounds:
		return fmt.Sprintf("a tartomány /%d és /%d között lehet: %s", MinScanRangePrefix, MaxScanRangePrefix, e.Item)
	case ScanRangeReserved:
		return fmt.Sprintf("loopback (127.x.x.x), multicast (224.0.0.0/4), 0.x.x.x vagy 255.255.255.255 cím nem pásztázható: %s", e.Item)
	case ScanRangeLinkLocal:
		return fmt.Sprintf("link-local (169.254.x.x) cím nem pásztázható: %s", e.Item)
	case ScanRangeMetadata:
		return fmt.Sprintf("felhőszolgáltatói metaadat-cím (169.254.169.254, 100.100.100.200), vagy azt tartalmazó tartomány, nem pásztázható: %s", e.Item)
	case ScanRangePublic:
		return fmt.Sprintf("nyilvános cím nem adható meg felhőből, csak a gép helyi agent.json cidrs listájában: %s", e.Item)
	case ScanRangeTooMany:
		return fmt.Sprintf("legfeljebb %d IP-cím vagy tartomány adható meg", MaxScanRanges)
	default:
		return fmt.Sprintf("érvénytelen IPv4-cím vagy tartomány: %s", e.Item)
	}
}

func ParseScanRanges(text string) ([]string, error) {
	if len(text) > maxScanRangeTextLen {
		return nil, &ScanRangeError{Kind: ScanRangeTooMany}
	}
	return NormalizeScanRanges(strings.Split(text, ","))
}

// ADR-0139
func NormalizeScanRanges(items []string) ([]string, error) {
	var result []string
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		canonical, _, err := normalizeScanRange(item)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
		if len(result) > MaxScanRanges {
			return nil, &ScanRangeError{Kind: ScanRangeTooMany}
		}
	}
	return result, nil
}

// ADR-0139
func RequestableScanRanges(items []string) []string {
	var result []string
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		canonical, class, err := normalizeScanRange(strings.TrimSpace(item))
		if err != nil || !class.CloudAllowed() {
			continue
		}
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
		if len(result) == MaxScanRanges {
			break
		}
	}
	return result
}

func normalizeScanRange(item string) (string, ScanClass, error) {
	address, bits, hasPrefix := strings.Cut(item, "/")
	parsed, err := netip.ParseAddr(address)
	if err != nil || !parsed.Is4() {
		return "", ScanClassInvalid, &ScanRangeError{Kind: ScanRangeInvalid, Item: item}
	}
	prefix := netip.PrefixFrom(parsed, parsed.BitLen())
	canonical := parsed.String()
	if hasPrefix {
		if len(bits) == 0 || len(bits) > 2 || strings.Trim(bits, "0123456789") != "" {
			return "", ScanClassInvalid, &ScanRangeError{Kind: ScanRangeInvalid, Item: item}
		}
		prefixLength := int(bits[0] - '0')
		if len(bits) == 2 {
			prefixLength = prefixLength*10 + int(bits[1]-'0')
		}
		if prefixLength < MinScanRangePrefix || prefixLength > MaxScanRangePrefix {
			return "", ScanClassInvalid, &ScanRangeError{Kind: ScanRangePrefixOutOfBounds, Item: item}
		}
		prefix = netip.PrefixFrom(parsed, prefixLength).Masked()
		canonical = prefix.String()
	}
	class := classifyScanPrefix(prefix)
	switch class {
	case ScanClassMetadata:
		return "", class, &ScanRangeError{Kind: ScanRangeMetadata, Item: item}
	case ScanClassLinkLocal:
		return "", class, &ScanRangeError{Kind: ScanRangeLinkLocal, Item: item}
	case ScanClassLoopback, ScanClassMulticast, ScanClassUnspecified, ScanClassBroadcast:
		return "", class, &ScanRangeError{Kind: ScanRangeReserved, Item: item}
	case ScanClassTooBroad:
		return "", class, &ScanRangeError{Kind: ScanRangePrefixOutOfBounds, Item: item}
	}
	return canonical, class, nil
}
