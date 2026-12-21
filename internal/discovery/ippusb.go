package discovery

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	mdns "github.com/hashicorp/mdns"
)

const maxIPPUSBTargets = 64

type loopbackInterfaceSelector func() ([]*net.Interface, error)

// ADR-0101
type IPPUSBBrowser struct {
	query      mdnsQueryFunc
	interfaces loopbackInterfaceSelector
}

func NewIPPUSBBrowser() *IPPUSBBrowser {
	return &IPPUSBBrowser{query: productionMDNSQuery(), interfaces: eligibleLoopbackInterfaces}
}

func (browser *IPPUSBBrowser) Browse(
	ctx context.Context,
	_ []string,
	limit int,
) ([]printeripp.Target, error) {
	if limit <= 0 || limit > maxIPPUSBTargets {
		limit = maxIPPUSBTargets
	}
	interfaces, err := browser.interfaces()
	if err != nil {
		return nil, err
	}
	targets := make(map[string]printeripp.Target)
	var queryErrors []error
	for _, iface := range interfaces {
		if ctx.Err() != nil {
			return sortedIPPUSBTargets(targets), ctx.Err()
		}
		queryErr := drainMDNSQuery(ctx, browser.query, "_ipp._tcp", iface, func(entry *mdns.ServiceEntry) {
			if len(targets) >= limit {
				return
			}
			target, key, ok := ippUSBTargetFromEntry(entry)
			if !ok {
				return
			}
			current, exists := targets[key]
			if !exists || (current.Host == "::1" && target.Host == "127.0.0.1") {
				targets[key] = target
			}
		})
		if queryErr != nil && ctx.Err() == nil {
			queryErrors = append(queryErrors, queryErr)
		}
	}
	if ctx.Err() != nil {
		return sortedIPPUSBTargets(targets), ctx.Err()
	}
	return sortedIPPUSBTargets(targets), errors.Join(queryErrors...)
}

func eligibleLoopbackInterfaces() ([]*net.Interface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	result := make([]*net.Interface, 0, 1)
	for index := range interfaces {
		iface := &interfaces[index]
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback != 0 {
			result = append(result, iface)
		}
	}
	return result, nil
}

func ippUSBTargetFromEntry(entry *mdns.ServiceEntry) (printeripp.Target, string, bool) {
	if entry == nil || !matchesServiceName(entry.Name, "_ipp._tcp") {
		return printeripp.Target{}, "", false
	}
	connectorSerial, serialFound := firstTXTValue(entry.InfoFields, "usb_SER")
	connectorHWID, hwidFound := firstTXTValue(entry.InfoFields, "usb_HWID")
	if !serialFound || !hwidFound {
		return printeripp.Target{}, "", false
	}
	resourcePath, _ := firstTXTValue(entry.InfoFields, "rp")
	address := ""
	if entry.AddrV4 != nil && entry.AddrV4.IsLoopback() {
		address = entry.AddrV4.String()
	} else if entry.AddrV6 != nil && entry.AddrV6.IsLoopback() {
		address = entry.AddrV6.String()
	} else if entry.AddrV6IPAddr != nil && entry.AddrV6IPAddr.IP != nil && entry.AddrV6IPAddr.IP.IsLoopback() {
		address = entry.AddrV6IPAddr.IP.String()
	}
	if address == "" {
		return printeripp.Target{}, "", false
	}
	target, err := printeripp.NewIPPUSBTarget(
		address, entry.Port, resourcePath, connectorSerial, connectorHWID,
	)
	if err != nil {
		return printeripp.Target{}, "", false
	}
	key := target.ConnectorSerial + "\x00" + strconv.Itoa(int(target.Port)) + "\x00" + target.ConnectorHWID
	return target, key, true
}

func sortedIPPUSBTargets(targets map[string]printeripp.Target) []printeripp.Target {
	result := slices.AppendSeq(make([]printeripp.Target, 0, len(targets)), maps.Values(targets))
	slices.SortFunc(result, func(a, b printeripp.Target) int {
		return cmp.Or(
			strings.Compare(a.ConnectorSerial, b.ConnectorSerial),
			strings.Compare(a.ConnectorHWID, b.ConnectorHWID),
			strings.Compare(a.Host, b.Host),
			cmp.Compare(a.Port, b.Port),
		)
	})
	return result
}
