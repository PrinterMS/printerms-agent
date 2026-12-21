package discovery

import (
	"context"
	"errors"
	"io"
	"log"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	mdns "github.com/hashicorp/mdns"
)

const (
	mdnsQueryTimeout  = time.Second
	maxMDNSCandidates = 1024
	registeredIPPPort = 631
)

var ippServiceTypes = []string{"_ipp._tcp", "_ipps._tcp"}

type IPPTargetBrowser interface {
	Browse(context.Context, []string, int) ([]printeripp.Target, error)
}

type mdnsQueryFunc func(context.Context, string, *net.Interface, chan<- *mdns.ServiceEntry) error
type multicastInterfaceSelector func([]netip.Prefix) ([]*net.Interface, error)

type MDNSBrowser struct {
	query      mdnsQueryFunc
	interfaces multicastInterfaceSelector
}

func NewMDNSBrowser() *MDNSBrowser {
	return &MDNSBrowser{query: productionMDNSQuery(), interfaces: eligibleMulticastInterfaces}
}

func productionMDNSQuery() mdnsQueryFunc {
	discardLogger := log.New(io.Discard, "", 0)
	return func(ctx context.Context, service string, iface *net.Interface, entries chan<- *mdns.ServiceEntry) error {
		return mdns.QueryContext(ctx, &mdns.QueryParam{
			Service: service, Domain: "local", Timeout: mdnsQueryTimeout,
			Interface: iface, Entries: entries, Logger: discardLogger,
		})
	}
}

func drainMDNSQuery(
	ctx context.Context,
	query mdnsQueryFunc,
	service string,
	iface *net.Interface,
	handle func(*mdns.ServiceEntry),
) error {
	entries := make(chan *mdns.ServiceEntry)
	queryDone := make(chan error, 1)
	go func() {
		queryDone <- query(ctx, service, iface, entries)
		close(entries)
	}()
	for entry := range entries {
		handle(entry)
	}
	return <-queryDone
}

// ADR-0101
func (browser *MDNSBrowser) Browse(
	ctx context.Context,
	scope []string,
	limit int,
) ([]printeripp.Target, error) {
	prefixes, err := prefixesForScope(scope)
	if err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		return nil, nil
	}
	if limit <= 0 || limit > maxMDNSCandidates {
		limit = maxMDNSCandidates
	}
	interfaces, err := browser.interfaces(prefixes)
	if err != nil {
		return nil, err
	}

	targets := make(map[string]printeripp.Target)
	var queryErrors []error
	for _, iface := range interfaces {
		for _, service := range ippServiceTypes {
			if ctx.Err() != nil {
				return sortedTargets(targets), ctx.Err()
			}
			queryErr := drainMDNSQuery(ctx, browser.query, service, iface, func(entry *mdns.ServiceEntry) {
				if len(targets) >= limit {
					return
				}
				for _, target := range targetsFromEntry(entry, service, iface, prefixes) {
					if len(targets) >= limit {
						break
					}
					targets[targetKey(target)] = target
				}
			})
			if queryErr != nil && ctx.Err() == nil {
				queryErrors = append(queryErrors, queryErr)
			}
		}
	}
	if ctx.Err() != nil {
		return sortedTargets(targets), ctx.Err()
	}
	return sortedTargets(targets), errors.Join(queryErrors...)
}

func prefixesForScope(scope []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(scope))
	for _, configured := range scope {
		value := strings.TrimSpace(configured)
		if address, err := netip.ParseAddr(value); err == nil {
			address = address.WithZone("").Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(address, address.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, errors.New("DNS-SD scope contains an invalid IP address or CIDR")
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func eligibleMulticastInterfaces(prefixes []netip.Prefix) ([]*net.Interface, error) {
	interfaces, err := PhysicalLANInterfaces()
	if err != nil {
		return nil, err
	}
	eligible := make([]*net.Interface, 0, len(interfaces))
	for _, iface := range interfaces {
		if iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		addresses, addressErr := iface.Addrs()
		if addressErr != nil || !interfaceOverlapsScope(addresses, prefixes) {
			continue
		}
		eligible = append(eligible, iface)
	}
	return eligible, nil
}

func interfaceOverlapsScope(addresses []net.Addr, prefixes []netip.Prefix) bool {
	for _, address := range addresses {
		if parsed, ok := interfaceAddress(address); ok && addressInScope(parsed, prefixes) {
			return true
		}
	}
	return false
}

func interfaceAddress(address net.Addr) (netip.Addr, bool) {
	value := address.String()
	if slash := strings.LastIndexByte(value, '/'); slash >= 0 {
		value = value[:slash]
	}
	if percent := strings.LastIndexByte(value, '%'); percent >= 0 {
		value = value[:percent]
	}
	parsed, err := netip.ParseAddr(value)
	return parsed.Unmap(), err == nil
}

func targetsFromEntry(
	entry *mdns.ServiceEntry,
	service string,
	iface *net.Interface,
	prefixes []netip.Prefix,
) []printeripp.Target {
	if entry == nil || entry.Port != registeredIPPPort || !matchesServiceName(entry.Name, service) {
		return nil
	}
	resourcePath, _ := firstTXTValue(entry.InfoFields, "rp")
	secure := service == "_ipps._tcp"
	serverName := ""
	if secure {
		serverName = mdnsServerName(entry.Host)
	}

	addresses := serviceEntryAddresses(entry, iface)
	targets := make([]printeripp.Target, 0, len(addresses))
	for _, address := range addresses {
		parsed, err := netip.ParseAddr(address)
		if err != nil || !candidateAddressAllowed(parsed, prefixes) {
			continue
		}
		target, err := printeripp.NewTarget(parsed.Unmap().String(), resourcePath, serverName, secure)
		if err != nil && serverName != "" {
			target, err = printeripp.NewTarget(parsed.Unmap().String(), resourcePath, "", secure)
		}
		if err == nil {
			targets = append(targets, target)
		}
	}
	return targets
}

func serviceEntryAddresses(entry *mdns.ServiceEntry, iface *net.Interface) []string {
	addresses := make([]string, 0, 2)
	if entry.AddrV4 != nil {
		addresses = append(addresses, entry.AddrV4.String())
	}
	if entry.AddrV6IPAddr != nil && entry.AddrV6IPAddr.IP != nil {
		address := *entry.AddrV6IPAddr
		if address.IP.IsLinkLocalUnicast() && address.Zone == "" && iface != nil {
			address.Zone = iface.Name
		}
		addresses = append(addresses, address.String())
	} else if entry.AddrV6 != nil {
		address := net.IPAddr{IP: entry.AddrV6}
		if address.IP.IsLinkLocalUnicast() && iface != nil {
			address.Zone = iface.Name
		}
		addresses = append(addresses, address.String())
	}
	return addresses
}

func candidateAddressAllowed(address netip.Addr, prefixes []netip.Prefix) bool {
	unscoped := address.WithZone("").Unmap()
	if !unscoped.IsValid() || unscoped.IsUnspecified() || unscoped.IsMulticast() || unscoped.IsLoopback() {
		return false
	}
	if address.Is6() && address.IsLinkLocalUnicast() && address.Zone() == "" {
		return false
	}
	return addressInScope(unscoped, prefixes)
}

func addressInScope(address netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Addr().BitLen() == address.BitLen() && prefix.Contains(address) {
			return true
		}
	}
	return false
}

func matchesServiceName(name, service string) bool {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	suffix := "." + strings.ToLower(service) + ".local"
	return strings.HasSuffix(name, suffix) && len(name) > len(suffix)
}

func firstTXTValue(fields []string, wantedKey string) (string, bool) {
	for _, field := range fields {
		key, value, found := strings.Cut(field, "=")
		if strings.EqualFold(key, wantedKey) {
			return value, found
		}
	}
	return "", false
}

func mdnsServerName(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "local" || !strings.HasSuffix(host, ".local") {
		return ""
	}
	return host
}

func targetKey(target printeripp.Target) string {
	security := "plain"
	if target.Secure {
		security = "secure"
	}
	return target.Host + "\x00" + target.ResourcePath + "\x00" + target.ServerName + "\x00" + security +
		"\x00" + strconv.Itoa(int(target.Port)) + "\x00" + target.Transport +
		"\x00" + target.ConnectorSerial + "\x00" + target.ConnectorHWID
}

func sortedTargets(targets map[string]printeripp.Target) []printeripp.Target {
	result := make([]printeripp.Target, 0, len(targets))
	for _, key := range slices.Sorted(maps.Keys(targets)) {
		result = append(result, targets[key])
	}
	return result
}
