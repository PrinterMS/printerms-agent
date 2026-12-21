package agent

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/devicewalk"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type unidentifiedPrinter struct {
	host         string
	version      snmp.Version
	community    string
	manufacturer string
	model        string
	firmware     string
	sysObjectID  string
	lastSeenAt   time.Time
}

// ADR-0091
func (a *Agent) recordUnidentifiedLocked(id discovery.Identity, seenAt time.Time) {
	if !id.SNMPAvailable || id.Host == "" {
		return
	}
	if a.unidentified == nil {
		a.unidentified = map[string]*unidentifiedPrinter{}
	}
	entry, ok := a.unidentified[id.Host]
	if !ok {
		if len(a.unidentified) >= proto.MaxUnidentifiedPrinters {
			return
		}
		entry = &unidentifiedPrinter{host: id.Host}
		a.unidentified[id.Host] = entry
	}
	entry.version, entry.community = id.Version, id.Community
	entry.manufacturer, entry.model, entry.firmware = id.Manufacturer, id.Model, id.Firmware
	entry.sysObjectID = id.SysObjectID
	entry.lastSeenAt = seenAt
}

// ADR-0091
func (a *Agent) pruneUnidentifiedLocked(found, identified map[string]bool, probed map[string]bool, now time.Time) {
	for host, entry := range a.unidentified {
		switch {
		case identified[host],
			probed[host] && !found[host],
			now.Sub(entry.lastSeenAt) > knownPrinterRetention:
			delete(a.unidentified, host)
		}
	}
}

// ADR-0091
func (a *Agent) unidentifiedHealth() []proto.UnidentifiedPrinter {
	a.mu.Lock()
	out := make([]proto.UnidentifiedPrinter, 0, len(a.unidentified))
	for _, entry := range a.unidentified {
		address, err := netip.ParseAddr(entry.host)
		if err != nil || !address.Is4() || address.String() != entry.host || entry.sysObjectID == "" ||
			!proto.ValidSysObjectID(entry.sysObjectID) {
			continue
		}
		ref := proto.SanitizeDeviceRef(proto.DeviceRef{Manufacturer: entry.manufacturer, Model: entry.model, Firmware: entry.firmware})
		out = append(out, proto.UnidentifiedPrinter{
			IPAddress: entry.host, Manufacturer: ref.Manufacturer, Model: ref.Model, Firmware: ref.Firmware,
			SysObjectID: entry.sysObjectID, LastSeenAt: entry.lastSeenAt.UTC().Truncate(time.Second),
		})
	}
	a.mu.Unlock()
	slices.SortFunc(out, func(x, y proto.UnidentifiedPrinter) int { return strings.Compare(x.IPAddress, y.IPAddress) })
	return out
}

func (a *Agent) unidentifiedAt(host string) (unidentifiedPrinter, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.unidentified[host]
	if !ok {
		return unidentifiedPrinter{}, false
	}
	return *entry, true
}

// ADR-0091
func (a *Agent) performUnidentifiedWalk(ctx context.Context, request client.RemoteDeviceWalk) (client.DeviceWalkUpload, string) {
	entry, ok := a.unidentifiedAt(request.Host)
	if !ok || (request.SysObjectID != "" && request.SysObjectID != entry.sysObjectID) {
		return client.DeviceWalkUpload{}, walkFailDeviceNotFound
	}
	if !a.inEffectiveScope(entry.host) {
		return client.DeviceWalkUpload{}, walkFailRejectedScope
	}
	workCtx, cancelWork, err := a.beginTargetWork(ctx, printeripp.Target{Host: entry.host})
	if err != nil {
		return client.DeviceWalkUpload{}, walkFailNotOwner
	}
	defer cancelWork()
	walkCtx, cancel := context.WithTimeout(workCtx, deviceWalkBudget)
	defer cancel()
	target := &device{host: entry.host, version: entry.version, community: entry.community, snmpAvailable: true}
	sess, err := a.dialDeviceWalk(walkCtx, target, a.guardOptions(boundary.Enforce, entry.sysObjectID, false))
	if err != nil {
		return client.DeviceWalkUpload{}, walkFailSNMPUnreachable
	}
	defer func() { _ = sess.Close() }()
	proof := stillUnidentified(sess, entry)
	return a.walkFixture(walkCtx, sess, proof, devicewalk.Identity{
		Manufacturer: entry.manufacturer, Model: entry.model, Firmware: entry.firmware, SysObjectID: entry.sysObjectID,
	}, request.RequestID)
}

// ADR-0091
func stillUnidentified(sess snmp.Session, entry unidentifiedPrinter) identityProof {
	baseline, err := snmp.CollectBaselineScalars(sess)
	if err != nil {
		return identityUnreadable
	}
	if baseline.SysObjectID != entry.sysObjectID ||
		strings.TrimSpace(baseline.Serial) != "" || snmp.CollectStandardSerial(sess) != "" {
		return identityMismatch
	}
	return identityProven
}
