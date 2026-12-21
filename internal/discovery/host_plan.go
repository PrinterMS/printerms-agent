package discovery

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/config"
)

const defaultHostBudget = 8192

type hostRange struct{ first, last netip.Addr }

type HostPlan struct {
	ranges []hostRange
	Total  uint64
	Key    string
}

func NewHostPlan(scopes []string, scanless bool) (HostPlan, []error) {
	var ranges []hostRange
	var rejected []error
	for _, scope := range scopes {
		r, include, err := parseHostRange(strings.TrimSpace(scope), scanless)
		if err != nil {
			rejected = append(rejected, err)
		}
		if include {
			ranges = append(ranges, r)
		}
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].first.Compare(ranges[j].first) < 0 })
	merged := make([]hostRange, 0, len(ranges))
	for _, r := range ranges {
		if len(merged) > 0 {
			previous := &merged[len(merged)-1]
			if previous.first.Is4() == r.first.Is4() && (r.first.Compare(previous.last) <= 0 || previous.last.Next() == r.first) {
				if r.last.Compare(previous.last) > 0 {
					previous.last = r.last
				}
				continue
			}
		}
		merged = append(merged, r)
	}
	plan := HostPlan{ranges: merged}
	hash := sha256.New()
	for _, r := range merged {
		plan.Total += rangeSize(r)
		_, _ = fmt.Fprintf(hash, "%s-%s\n", r.first, r.last)
	}
	plan.Key = hex.EncodeToString(hash.Sum(nil))
	return plan, rejected
}

// ADR-0101
func parseHostRange(scope string, scanless bool) (hostRange, bool, error) {
	if addr, err := netip.ParseAddr(scope); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		if config.DeniedHost(addr) {
			class := config.ClassifyScanPrefix(netip.PrefixFrom(addr, addr.BitLen()))
			return hostRange{}, false, deniedScopeError(scope, class)
		}
		return hostRange{addr, addr}, true, nil
	}
	prefix, err := netip.ParsePrefix(scope)
	if err != nil {
		return hostRange{}, false, fmt.Errorf("invalid discovery scope %q", scope)
	}
	if scanless {
		return hostRange{}, false, nil
	}
	prefix = config.UnmapScanPrefix(prefix).Masked()
	bits := prefix.Addr().BitLen() - prefix.Bits()
	if bits > 16 {
		if prefix.Addr().Is6() {
			return hostRange{}, false, nil
		}
		return hostRange{}, false, fmt.Errorf("discovery scope %q exceeds /16", scope)
	}
	if class := config.ClassifyScanPrefix(prefix); class.AlwaysDenied() {
		return hostRange{}, false, deniedScopeError(scope, class)
	}
	first := prefix.Addr()
	last := addHostOffset(first, (uint64(1)<<bits)-1)
	if first.Is4() && bits >= 2 {
		first = first.Next()
		last = last.Prev()
	}
	return hostRange{first, last}, true, nil
}

func deniedScopeError(scope string, class config.ScanClass) error {
	return fmt.Errorf("discovery scope %q is never scanned (%s)", scope, class)
}

func rangeSize(r hostRange) uint64 {
	first, last := r.first.As16(), r.last.As16()
	return binary.BigEndian.Uint64(last[8:]) - binary.BigEndian.Uint64(first[8:]) + 1
}

func addHostOffset(addr netip.Addr, offset uint64) netip.Addr {
	raw := addr.As16()
	for i := 15; i >= 0 && offset > 0; i-- {
		sum := uint64(raw[i]) + (offset & 255)
		raw[i] = byte(sum)
		offset = (offset >> 8) + (sum >> 8)
	}
	result := netip.AddrFrom16(raw)
	if addr.Is4() {
		return result.Unmap()
	}
	return result
}

func (p HostPlan) Window(offset uint64, budget int) (hosts []string, next uint64) {
	if p.Total == 0 {
		return nil, 0
	}
	if offset >= p.Total {
		offset = 0
	}
	if budget <= 0 {
		budget = defaultHostBudget
	}
	count := min(uint64(budget), p.Total-offset)
	hosts = make([]string, 0, int(count))
	next = (offset + count) % p.Total
	for _, r := range p.ranges {
		size := rangeSize(r)
		if offset >= size {
			offset -= size
			continue
		}
		addr := addHostOffset(r.first, offset)
		for remaining := size - offset; remaining > 0 && uint64(len(hosts)) < count; remaining-- {
			hosts = append(hosts, addr.String())
			addr = addr.Next()
		}
		if uint64(len(hosts)) == count {
			break
		}
		offset = 0
	}
	return hosts, next
}
